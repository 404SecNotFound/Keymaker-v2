/**
 * KEYM v2 — chunked container format with multi-slot envelope keys.
 *
 * Implements `docs/FORMAT-V2-DESIGN.md`. The Python reference
 * (`reference/keym2.py`) was written from that document *first*, across both
 * passes, and found seven places where the prose did not determine the bytes;
 * this file is written against the amended document and is cross-checked
 * against the reference for byte equality, which is the only test that can
 * catch the class of defect the worst of those seven belonged to.
 *
 * ## Why a separate file
 *
 * KEYM v1 must remain readable exactly as it is today, and
 * `scripts/fixtures/keymaker/` is append-only. Physical separation makes that
 * structural rather than a promise: nothing here can change how a v1 container
 * is parsed. `keymaker-crypto.ts` reaches this module through a dynamic import
 * in its version dispatch, which also keeps v2 out of the initial bundle.
 *
 * ## What v2 buys
 *
 * - **Multi-slot envelope keys** (§4). The payload is encrypted under a random
 *   per-container master key; each slot carries that key wrapped under one
 *   secret. Any slot opens the container, re-passwording never touches the
 *   ciphertext, and Phase 4's Shamir and passkey slots need no second format.
 * - **Unambiguous key material** (§4.1). v1's `password || keyfile` made
 *   `("ab","c")` and `("a","bc")` the same KDF input. Length prefixes and a
 *   hashed key file remove that — and make a 100 MB key file cost 32 bytes of
 *   KDF input instead of 100 MB.
 * - **Chunked AEAD** (§5). The plaintext no longer has to be held, encrypted
 *   and authenticated as one buffer, which is what forced the *format* to cap
 *   payloads at 100 MB. The in-memory paths still cap them there,
 *   MAX_PLAINTEXT_SIZE, because they assemble the plaintext as one array before
 *   encrypting and again after decrypting. The streaming core in this module
 *   does not: the app uses it, a chunk at a time, for a file of up to
 *   MAX_STREAM_PLAINTEXT_SIZE (1 GiB), but only where the page can save to a
 *   file the user chooses (see `save-target.ts`). The format is unbounded; the
 *   browser is not, and a browser without that save path keeps the 100 MB
 *   limit, because lifting it without streaming would swap a clear refusal for
 *   an out-of-memory tab.
 * - **Armor that cannot be mistaken for the magic** (§7): `keym2:` starts with
 *   0x6B, the magic with 0x4B.
 *
 * ## The one structural surprise
 *
 * There are **two AADs** (§5.3), not one. The payload is authenticated against
 * the 8-byte core header; each slot's wrap against the core header plus its own
 * 48-byte prefix. `slot_count` is deliberately in neither, because a slot table
 * has to be editable by someone holding exactly one slot's secret — see
 * `unwrapMasterKey` for why any other choice makes multi-slot unmaintainable.
 */

import {
  CipherId,
  dependencyUnavailable,
  describeWeakKdf,
  isUserFacingError,
  KdfId,
  kdfMemoryUnavailable,
  type KdfMemoryOperation,
  KeymakerError,
  loadNoble,
  runArgon2id,
  secureErase,
  validateKdfParams,
  writeMode,
  type KdfParams,
} from "./keymaker-crypto";
import { dropIgnorable, stripIgnorable } from "./keym-text";

// ---------------------------------------------------------------------------
// Constants (§3, §4.4, §5.1, §7)
// ---------------------------------------------------------------------------

export const KEYM2_VERSION_V2 = 0x02;
export const KEYM2_VERSION_V3 = 0x03;
/** v4 (FORMAT-V4-DESIGN.md): v3's header over a padded payload. */
export const KEYM2_VERSION_V4 = 0x04;

/** v2, v3 or v4: the versions this module reads and writes. */
function isKnownKeym2Version(version: number): boolean {
  return version === KEYM2_VERSION_V2 || version === KEYM2_VERSION_V3 || version === KEYM2_VERSION_V4;
}

/**
 * v3 §3 and v4 §2: a `container_id` in the core header and a MAC over the slot
 * table. Everything but v2 has both, and v4 changed neither.
 */
export function keym2HasAuthenticatedTable(version: number): boolean {
  return version === KEYM2_VERSION_V3 || version === KEYM2_VERSION_V4;
}

/** v4 §4: the payload seals a length-prefixed, zero-padded stream. */
export function keym2IsPadded(version: number): boolean {
  return version === KEYM2_VERSION_V4;
}

/**
 * The version this implementation *writes* by default.
 *
 * v3 §6 says writers SHOULD emit v3. This one does not yet, and the reason is
 * the same one `reference/keym2.py` gives: the app's containers are what the
 * frozen fixtures and the byte-equality cross-test are built from, and moving
 * the default before v3 has fixtures of its own would retire that coverage
 * rather than extend it.
 *
 * That argument was spent once v3 had thirteen vectors of its own in the corpus
 * and both implementations were held to them. What remained was a product
 * question — every reader that opens a v3 container has to have shipped first,
 * and a backup is the last place to find out one did not — and it has now been
 * answered: **new containers are v3.**
 *
 * Three readers had to learn v3 before this line could move, and the third is
 * the one that constrains it. `keym2.py` and this module are updatable. The
 * decryptor embedded in a self-extracting page (§7.2) is not: it ships *inside*
 * the backup, so a page written today runs the reader it was born with,
 * forever. That reader understands v2 and v3 as of this change, which is what
 * makes writing v3 safe rather than merely permitted.
 *
 * Nothing rewrites an existing backup. v1 and v2 containers stay readable
 * indefinitely (v3 §6), and moving one to v3 means decrypting and re-encrypting
 * it, which is the owner's decision and needs their secret.
 *
 * v4 (FORMAT-V4-DESIGN.md) pads the payload and is written on request only:
 * pass `KEYM2_VERSION_V4`. v4 §6 says MAY, not SHOULD, and leaves this default
 * alone, because the cost lands on the writer's medium — on paper, more bytes
 * are more symbols — and because the §7.2 page's reader stops at v3.
 */
export const KEYM2_VERSION = KEYM2_VERSION_V3;

/** §3, bytes [0, 8) in v2. The payload AAD. */
export const KEYM2_CORE_HEADER_LEN = 8;
const SLOT_TABLE_OFFSET = 9;


/**
 * v3 §3. The core header grows by a 16-byte `container_id`, and
 * `slot_table_mac` sits between `slot_count` and the table — at a fixed offset,
 * so a reader reaches it without first trusting `slot_count`.
 */
const CONTAINER_ID_LEN = 16;
const SLOT_TABLE_MAC_LEN = 32;
const CORE_HEADER_LEN_V3 = 24;
const SLOT_COUNT_OFFSET_V3 = 24;
const SLOT_TABLE_MAC_OFFSET_V3 = 25;
const SLOT_TABLE_OFFSET_V3 = 57;

/**
 * Version-dependent header geometry. Functions rather than lookup tables so an
 * unknown version is a loud failure at the point of use: a reader that has
 * passed `parseKeym2CoreHeader` cannot reach these with a bad version, but a
 * writer assembling a header by hand can, and should hear about it.
 */
function coreHeaderLen(version: number): number {
  if (version === KEYM2_VERSION_V2) return KEYM2_CORE_HEADER_LEN;
  if (keym2HasAuthenticatedTable(version)) return CORE_HEADER_LEN_V3;
  reject();
}

export function keym2SlotCountOffset(version: number): number {
  return coreHeaderLen(version);
}

export function keym2SlotTableOffset(version: number): number {
  if (version === KEYM2_VERSION_V2) return SLOT_TABLE_OFFSET;
  if (keym2HasAuthenticatedTable(version)) return SLOT_TABLE_OFFSET_V3;
  reject();
}


/** §4.4, bytes [0, 48) of a slot — the half its own wrap authenticates. */
const SLOT_PREFIX_LEN = 48;
const SLOT_SALT_OFFSET = 8;
const SLOT_PARAMS_OFFSET = 40;

const SALT_LEN = 32;
const MASTER_KEY_LEN = 32;
const TAG_LEN = 16;

/** §6. Bounded by a constant of the format, never by another field. */
const SLOT_COUNT_MIN = 1;
export const KEYM2_MAX_SLOTS = 8;

/**
 * How much of a container has to be read before its unlock can be priced.
 *
 * `keym2UnlockCost` needs every slot record, so this has to cover the largest
 * slot table the format permits — and the largest is not the one the number was
 * originally chosen against. 1 KiB was justified as "a v2 slot table is
 * 9 + slot_count x 96 and reaches 777 at the eight slots §6 allows", which was
 * true and is now the loosest of the four combinations:
 *
 *   | version | cipher  | table ends at |
 *   |---------|---------|---------------|
 *   | v2      | AES     |           777 |
 *   | v2      | chained |           905 |
 *   | v3      | AES     |           825 |
 *   | v3      | chained |           953 |
 *
 * v3 moved the table from 9 to 57, and the chained cipher's doubled tag makes a
 * slot 112 bytes rather than 96. The real worst case is 953, so 1 KiB still
 * holds — with 71 bytes of margin, not the 247 the original reasoning implies.
 * `keym2-dispatch.mts` asserts the relationship against the format constants so
 * a future version, cipher or slot bound cannot quietly outgrow it: a peek that
 * stopped short would return null and silently price nothing, on exactly the
 * expensive containers the notice exists for.
 */
export const KEYM2_HEADER_PEEK_BYTES = 1024;

/**
 * §5.1. A constant of the format, deliberately not a header field — a header
 * field would be an attacker-controlled allocation size read before
 * authentication. Overhead is 16 bytes per chunk, about 0.0015% at this size.
 */
export const KEYM2_CHUNK_SIZE = 1024 * 1024;

/** §7. Lowercase `k` (0x6B) is what distinguishes armor from the magic (0x4B). */
export const KEYM2_ARMOR_PREFIX = "keym2:";

/**
 * §7. Column width for armored output. Line breaks are **not** part of the
 * encoding — every reader strips whitespace — so this is presentation only and
 * changing it breaks nothing.
 *
 * Wrapped because one unbroken line is genuinely hostile, and measurably so.
 * A `<textarea>` laying out a single 1 MiB line blocks the main thread for
 * ~12 400 ms; the same megabyte wrapped costs ~407 ms. Since Keymaker's armor
 * is what a user copies out and pastes back into Decrypt, emitting one line
 * meant the app handed people input it then choked on — the self-inflicted
 * half of U4.
 *
 * 64 rather than MIME's 76: it is what PGP has always used, it survives
 * quoted-printable mail without re-wrapping, and it fits an 80-column terminal
 * with room for a quote marker.
 */
export const KEYM2_ARMOR_COLUMNS = 64;

/** §4.4. Unknown types are skipped, never rejected — getting that wrong is a
 *  data-loss bug, not an interop one. */
const SLOT_TYPE_PASSPHRASE = 0x00;
/** §4.7. Same 48-byte prefix again; nothing identifies the credential. */
export const KEYM2_SLOT_TYPE_PASSKEY = 0x01;
/** §4.6. Same 48-byte prefix; only the slot secret's origin differs. */
export const KEYM2_SLOT_TYPE_SHAMIR = 0x02;
/** §4.8. A passphrase *and* a share set, both needed. Same 48-byte prefix. */
export const KEYM2_SLOT_TYPE_BOTH = 0x03;

/**
 * §3.2, HKDF-SHA-256 — added by §4.6, with no cost parameters on purpose.
 *
 * Deliberately *not* a new member of `KdfId`. That enum is v1's, v1 is frozen,
 * and widening it would mean a v1 header declaring 0x02 became parseable. The
 * v2 slot parser is the only thing that should ever see this value, so it is
 * defined here and the slot's KDF type is widened locally.
 */
export const KEYM2_KDF_HKDF = 0x02;
export type Keym2KdfParams = KdfParams | { kdf: typeof KEYM2_KDF_HKDF };

/**
 * §6, and normative in both directions. A passphrase under HKDF is a password
 * with no stretching at all and nothing in any output would reveal it; a
 * 32-byte CSPRNG secret under Argon2id is a memory-hard cost paid to defend an
 * unguessable value. Only the first is a vulnerability, but a rule that admits
 * the second invites a writer to read the pairing as advice.
 */
function kdfIsLegalForSlotType(slotType: number, kdfId: number): boolean {
  if (slotType === SLOT_TYPE_PASSPHRASE) return kdfId === KdfId.PBKDF2 || kdfId === KdfId.ARGON2ID;
  if (slotType === KEYM2_SLOT_TYPE_SHAMIR) return kdfId === KEYM2_KDF_HKDF;
  if (slotType === KEYM2_SLOT_TYPE_PASSKEY) return kdfId === KEYM2_KDF_HKDF;
  // §4.8: the guessable half is a password, so exactly 0x00's KDFs.
  if (slotType === KEYM2_SLOT_TYPE_BOTH) return kdfId === KdfId.PBKDF2 || kdfId === KdfId.ARGON2ID;
  return false;
}

/** §3.3. The container flags byte is entirely reserved; the key-file hint moved
 *  into the slot, because it describes a slot and not a container. */
const CORE_FLAGS_RESERVED_MASK = 0xff;
const SLOT_FLAG_KEYFILE = 0x01; // §4.4, bit 0 = LSB
const SLOT_FLAGS_RESERVED_MASK = 0xfe;

const textEncoder = new TextEncoder();

// §4.1 / §4.3 domain separation. ASCII, which is byte-identical to UTF-8 here.
const CTX_KDF_INPUT = textEncoder.encode("keymaker.v2.kdf-input");
const CTX_KEYFILE = textEncoder.encode("keymaker.v2.keyfile");
const INFO_AES = textEncoder.encode("keymaker-v2-aes");
const INFO_CHACHA = textEncoder.encode("keymaker-v2-chacha");
const INFO_SLOT_AES = textEncoder.encode("keymaker-v2-slot-aes");
const INFO_SLOT_CHACHA = textEncoder.encode("keymaker-v2-slot-chacha");

// §4.6. The input string differs from CTX_KDF_INPUT so a 32-byte passphrase and
// a 32-byte share secret can never derive the same slot key.
const CTX_SHAMIR_INPUT = textEncoder.encode("keymaker.v2.shamir-input");
const INFO_SLOT_KEY = textEncoder.encode("keymaker.v2.slot-key");

// §4.7, the same argument a third time: a passphrase, a share secret and a PRF
// output are all 32 bytes and must not reach the same slot key.
const CTX_PASSKEY_INPUT = textEncoder.encode("keymaker.v2.passkey-input");
// §4.8, a fourth domain string, for the slot that takes both.
const CTX_BOTH_INPUT = textEncoder.encode("keymaker.v2.passphrase-and-shares");
// §4.7. The PRF salt is derived from slot_salt rather than stored. This differs
// from INFO_SLOT_KEY as hygiene rather than as a load-bearing separation: the
// two HKDF calls already take different IKMs, 32 bytes against 65.
const INFO_PRF_SALT = textEncoder.encode("keymaker.v2.prf-salt");

/**
 * v3 §5.1. The info string for the slot-table MAC key. It carries "v3" where
 * every string above carries "v2", which is the whole of the domain separation
 * required: `K_table` cannot collide with a payload key, a slot key or a PRF
 * salt, because no v2 derivation is ever handed this info string.
 */
const INFO_SLOT_TABLE = textEncoder.encode("keymaker.v3.slot-table");

/** A v2 container's absent `container_id`, named so the intent reads. */
const EMPTY = new Uint8Array(0);



const MAGIC = new Uint8Array([0x4b, 0x45, 0x59, 0x4d]); // "KEYM"

/**
 * §4.3. Constant, and deliberately not the slot index.
 *
 * Binding the wrap to its position looks strictly safer and is not: it would
 * lock each slot to its index, so removing one would force every later slot to
 * be re-wrapped — and re-wrapping a slot requires *that slot's* secret, which
 * whoever is removing a different slot does not have. A slot table has to be
 * mutable by someone holding one secret, or slots are not worth having.
 *
 * The trailing 0xFF puts this outside §5.2's nonce space, where every payload
 * nonce ends in 0x00 or 0x01. The keys already differ, so that buys nothing
 * cryptographically — it buys a reviewer seeing at a glance that no wrap nonce
 * and no payload nonce can ever coincide.
 */
const WRAP_NONCE = (() => {
  const n = new Uint8Array(12);
  n[11] = 0xff;
  return n;
})();

/**
 * Every rejection uses this one message.
 *
 * §6: "report every rejection as an ordinary decryption failure, with no detail
 * that distinguishes which check failed." A wrong password, a set reserved bit
 * and a malformed payload length are indistinguishable to the caller.
 */
function reject(): never {
  throw new Error("Decryption failed.");
}

function tagOverheadFor(cipher: CipherId): number {
  return cipher === CipherId.CHAINED ? TAG_LEN * 2 : TAG_LEN;
}

/** §3. 48-byte prefix + the wrapped master key and its tag(s). */
export function keym2SlotLen(cipher: CipherId): number {
  return SLOT_PREFIX_LEN + MASTER_KEY_LEN + tagOverheadFor(cipher);
}

function concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Core header and slot table (§3, §4.4)
// ---------------------------------------------------------------------------

export interface Keym2CoreHeader {
  cipher: CipherId;
  flags: number;
  /** Tag bytes per AEAD invocation: 16, or 32 for chained (§5.1). */
  tagOverhead: number;
  /** 0x02 or 0x03. v3 §3 widens the header; everything else is v2's. */
  version: number;
  /**
   * v3 §4. Empty for v2, where the field does not exist. **Not a secret** — it
   * appears in the clear in every copy of the backup, and two copies of the
   * same backup share it. Its only job is to make the slot AAD and the payload
   * AAD differ between containers that would otherwise be byte-identical.
   */
  containerId: Uint8Array;
}


export interface Keym2Slot {
  slotType: number;
  kdf: Keym2KdfParams;
  slotFlags: number;
  salt: Uint8Array;
  wrappedKey: Uint8Array;
  keyFileUsed: boolean;
}

function packCoreHeader(
  cipher: CipherId,
  flags: number,
  version: number = KEYM2_VERSION_V2,
  containerId: Uint8Array = EMPTY
): Uint8Array {
  if (keym2HasAuthenticatedTable(version) && containerId.length !== CONTAINER_ID_LEN) {
    throw new KeymakerError("invalid-input", "KEYM v3 and v4 require a 16-byte container id.");
  }
  if (version === KEYM2_VERSION_V2 && containerId.length !== 0) {
    throw new KeymakerError("invalid-input", "KEYM v2 containers have no container id.");
  }
  const header = new Uint8Array(coreHeaderLen(version));
  header.set(MAGIC, 0);
  header[4] = version;
  header[5] = cipher;
  header[6] = flags;
  // byte 7 stays zero — §3 reserved
  if (keym2HasAuthenticatedTable(version)) header.set(containerId, 8);
  return header;
}


function packSlotPrefix(
  kdf: Keym2KdfParams,
  slotFlags: number,
  salt: Uint8Array,
  slotType: number = SLOT_TYPE_PASSPHRASE
): Uint8Array {
  const prefix = new Uint8Array(SLOT_PREFIX_LEN);
  prefix[0] = slotType;
  prefix[1] = kdf.kdf;
  prefix[2] = slotFlags;
  // bytes 3..7 stay zero — §4.4 reserved, for every slot type. §4.6 considered
  // spending them on a digest of the reconstructed secret and did not.
  prefix.set(salt, SLOT_SALT_OFFSET);

  // §3.2. HKDF's whole parameter block is reserved, so the prefix is finished.
  if (kdf.kdf === KEYM2_KDF_HKDF) return prefix;

  const view = new DataView(prefix.buffer, prefix.byteOffset, prefix.byteLength);
  if (kdf.kdf === KdfId.PBKDF2) {
    view.setUint32(SLOT_PARAMS_OFFSET, kdf.params.iterations, false);
    // bytes 44..47 stay zero — §3.2 reserved
  } else {
    view.setUint16(SLOT_PARAMS_OFFSET, kdf.params.timeCost, false);
    view.setUint32(SLOT_PARAMS_OFFSET + 2, kdf.params.memoryKiB, false);
    prefix[SLOT_PARAMS_OFFSET + 6] = kdf.params.parallelism;
    // byte 47 stays zero — §3.2 reserved
  }
  return prefix;
}

/**
 * §3 and §6, everything checkable before the slot table is located.
 *
 * Every check here runs before any KDF is invoked, and before a single byte is
 * allocated on the strength of something the container claims about itself.
 */
export function parseKeym2CoreHeader(data: Uint8Array): Keym2CoreHeader {
  // Enough bytes to read the version before dispatching on it. Five is the
  // magic plus the version byte, and it is all this first check can assume:
  // how much more is required depends on the answer.
  if (data.length < 5) reject();

  for (let i = 0; i < MAGIC.length; i++) {
    if (data[i] !== MAGIC[i]) reject();
  }
  const version = data[4] as number;
  // v3 §6: a v3 reader MUST open v1, v2 and v3, and v4 §6 adds v4. v1 has its
  // own module; here the bound is v2, v3 or v4, and anything else is an unknown
  // version — which is how a v3-only reader refuses 0x04, as v4 §6 relies on.
  if (!isKnownKeym2Version(version)) reject();
  if (data.length < keym2SlotTableOffset(version)) reject();


  const cipher = data[5] as CipherId;
  const flags = data[6] as number;

  if (cipher !== CipherId.AES_256_GCM && cipher !== CipherId.CHACHA20_POLY1305 && cipher !== CipherId.CHAINED) {
    reject();
  }
  // §3.3 — the container flags byte is entirely reserved since the slot
  // amendment. The header is AAD, so a non-zero reserved bit cannot be
  // attacker-introduced without failing authentication: it can only have been
  // written deliberately by a writer that believed it meant something.
  if (flags & CORE_FLAGS_RESERVED_MASK) reject();
  if (data[7] !== 0) reject(); // §3 reserved

  return {
    cipher,
    flags,
    tagOverhead: tagOverheadFor(cipher),
    version,
    containerId: keym2HasAuthenticatedTable(version) ? data.slice(8, 8 + CONTAINER_ID_LEN) : EMPTY,
  };
}


/** Everything before the payload: what a reader needs before it touches a chunk. */
interface Keym2Head {
  core: Keym2CoreHeader;
  coreBytes: Uint8Array;
  /** Raw fixed-width slot records, unparsed — see `parseKeym2Slot`. */
  records: Uint8Array[];
  /** v3 §3, the stored `slot_table_mac`; null for a v2 container. */
  slotTableMac: Uint8Array | null;
  /** §3, where the first chunk starts. */
  payloadOffset: number;
}

interface Keym2Container extends Keym2Head {
  payload: Uint8Array;
}


/**
 * Split a container's head into core header and raw slot records, from the
 * head bytes and the container's total length alone.
 *
 * `head` is the container's first `min(totalLength, KEYM2_HEADER_PEEK_BYTES)`
 * bytes, or more (the whole container is fine). Every length check runs
 * against `totalLength`, and every one of them compares against a bound no
 * larger than the largest head the format permits (953 bytes, see
 * `KEYM2_HEADER_PEEK_BYTES`), so for those checks a head of that many bytes and
 * the whole container give the same answer: this is §6's checks in the order
 * `parseKeym2Container` has always run them, and the streaming reader runs
 * exactly these.
 *
 * Slot *contents* are deliberately not parsed here (§4.4, finding F7). A reader
 * validates only the slots it attempts, because validating a slot it is going
 * to skip would let a future slot type make older readers reject containers
 * they could otherwise open through a perfectly valid passphrase slot beside
 * it.
 */
function parseKeym2Head(head: Uint8Array, totalLength: number): Keym2Head {
  if (head.length < Math.min(totalLength, KEYM2_HEADER_PEEK_BYTES) || head.length > totalLength) {
    // A caller bug, not a property of the container: the checks below would
    // be answering a different question from the one §6 asks.
    throw new Error("KEYM: parseKeym2Head needs the container's leading bytes.");
  }
  return readKeym2Table(head, totalLength);
}

/** The writer keeps only the complete table after a direct save. */
function readKeym2Table(head: Uint8Array, totalLength: number): Keym2Head {
  const core = parseKeym2CoreHeader(head);

  const slotCount = head[keym2SlotCountOffset(core.version)] as number;
  if (slotCount < SLOT_COUNT_MIN || slotCount > KEYM2_MAX_SLOTS) reject();

  const width = keym2SlotLen(core.cipher);
  const table = keym2SlotTableOffset(core.version);
  const payloadOffset = table + slotCount * width;

  // §6: shorter than payload_offset plus the minimum payload for one chunk.
  // The smallest chunk is zero plaintext bytes and its tag(s).
  if (head.length < payloadOffset || totalLength < payloadOffset + core.tagOverhead) reject();

  const records: Uint8Array[] = [];
  for (let i = 0; i < slotCount; i++) {
    records.push(head.subarray(table + i * width, table + (i + 1) * width));
  }
  return {
    core,
    coreBytes: head.subarray(0, coreHeaderLen(core.version)),
    records,
    // Read at a fixed offset, deliberately without consulting `slot_count` —
    // that is why v3 §3 puts the MAC *before* the table rather than after it.
    slotTableMac:
      keym2HasAuthenticatedTable(core.version)
        ? head.subarray(SLOT_TABLE_MAC_OFFSET_V3, SLOT_TABLE_MAC_OFFSET_V3 + SLOT_TABLE_MAC_LEN)
        : null,
    payloadOffset,
  };
}

/** Read-only layout for the inspector. A partial armored paste supplies no
 * total length. Its bounded prefix can establish header ranges only. */
export function inspectKeym2Head(peek: Uint8Array, totalLength: number | null): Keym2Head {
  if (totalLength !== null && (!Number.isSafeInteger(totalLength) || totalLength < peek.length)) reject();
  const head = readKeym2Table(peek, totalLength ?? peek.length);
  if (totalLength !== null) chunkGeometry(totalLength - head.payloadOffset, head.core.tagOverhead);
  return head;
}

/**
 * Split a container into core header, raw slot records and payload: the head
 * as `parseKeym2Head` reads it, and the rest.
 */
function parseKeym2Container(data: Uint8Array): Keym2Container {
  const head = parseKeym2Head(data, data.length);
  return { ...head, payload: data.subarray(head.payloadOffset) };
}


/**
 * §4.4 and §6, for one slot. Returns null when this slot cannot be attempted.
 *
 * Null rather than a throw, because a slot the reader cannot use is not yet a
 * failure — the caller tries the next one. Finding F6: an unknown slot type,
 * a set reserved field and out-of-bounds parameters are all the same event from
 * the reader's side, and only exhausting the slot table is a rejection.
 *
 * Parsing and validation are the same function on purpose. §6 requires every
 * check to run *before* that slot's KDF is invoked, and KM-14 happened because
 * nothing about the shape of the v1 code made an omitted bounds check visible.
 * There is no way to obtain a `Keym2Slot` that has not been bounds-checked.
 */
export function parseKeym2Slot(record: Uint8Array): Keym2Slot | null {
  if (record.length < SLOT_PREFIX_LEN) return null;

  const slotType = record[0] as number;
  const kdfId = record[1] as number;
  const slotFlags = record[2] as number;

  if (
    slotType !== SLOT_TYPE_PASSPHRASE &&
    slotType !== KEYM2_SLOT_TYPE_SHAMIR &&
    slotType !== KEYM2_SLOT_TYPE_PASSKEY &&
    slotType !== KEYM2_SLOT_TYPE_BOTH
  ) {
    return null;
  }
  for (let i = 3; i < 8; i++) if (record[i] !== 0) return null; // §4.4 reserved
  if (slotFlags & SLOT_FLAGS_RESERVED_MASK) return null; // §4.4 reserved bits
  // §6, the slot_type/slot_kdf_id pairing, checked before any KDF runs. This is
  // what makes "a passphrase slot declaring HKDF" unreachable rather than
  // merely discouraged.
  if (!kdfIsLegalForSlotType(slotType, kdfId)) return null;

  const view = new DataView(record.buffer, record.byteOffset, record.byteLength);

  let kdf: Keym2KdfParams;
  if (kdfId === KEYM2_KDF_HKDF) {
    // §3.2. All eight parameter bytes reserved, so there is nothing to bound
    // and validateKdfParams has nothing to say about this slot.
    for (let i = SLOT_PARAMS_OFFSET; i < SLOT_PARAMS_OFFSET + 8; i++) {
      if (record[i] !== 0) return null;
    }
    return {
      slotType,
      kdf: { kdf: KEYM2_KDF_HKDF },
      slotFlags,
      salt: record.slice(SLOT_SALT_OFFSET, SLOT_SALT_OFFSET + SALT_LEN),
      wrappedKey: record.slice(SLOT_PREFIX_LEN),
      keyFileUsed: false,
    };
  }
  if (kdfId === KdfId.PBKDF2) {
    for (let i = 44; i < 48; i++) if (record[i] !== 0) return null; // §3.2 reserved
    kdf = { kdf: KdfId.PBKDF2, params: { iterations: view.getUint32(SLOT_PARAMS_OFFSET, false) } };
  } else if (kdfId === KdfId.ARGON2ID) {
    if (record[47] !== 0) return null; // §3.2 reserved
    kdf = {
      kdf: KdfId.ARGON2ID,
      params: {
        timeCost: view.getUint16(SLOT_PARAMS_OFFSET, false),
        memoryKiB: view.getUint32(SLOT_PARAMS_OFFSET + 2, false),
        parallelism: record[SLOT_PARAMS_OFFSET + 6] as number,
      },
    };
  } else {
    return null;
  }

  // §6's bounds, shared verbatim with v1 — same table, same asymmetry (upper
  // bounds are the security control and apply on read; lower bounds are policy
  // for new containers only). Reusing v1's validator rather than restating the
  // numbers means the two versions cannot drift apart.
  try {
    validateKdfParams(kdf, "decrypt");
  } catch {
    return null;
  }

  return {
    slotType,
    kdf,
    slotFlags,
    salt: record.slice(SLOT_SALT_OFFSET, SLOT_SALT_OFFSET + SALT_LEN),
    wrappedKey: record.slice(SLOT_PREFIX_LEN),
    keyFileUsed: (slotFlags & SLOT_FLAG_KEYFILE) !== 0,
  };
}

/**
 * §5.3 `slot_aad_j = core header || slot j's prefix`.
 *
 * Both halves are contiguous ranges of real container bytes, which is
 * deliberate: an AAD assembled out of fields a reader has to reconstruct is an
 * AAD two implementations can quietly disagree about.
 */
function slotAad(coreBytes: Uint8Array, record: Uint8Array): Uint8Array {
  return concat([coreBytes, record.subarray(0, SLOT_PREFIX_LEN)]);
}

// ---------------------------------------------------------------------------
// Slot table authentication (v3 §5)
// ---------------------------------------------------------------------------
//
// What v3 adds, and the only thing it adds. A v2 slot table is authenticated
// slot-by-slot and never as a whole, so an attacker who can write the file can
// delete a slot and the container still opens for everyone else — silently, and
// permanently for whoever was enrolled in the deleted slot.
//
// The fix survives the constraint stated at WRAP_NONCE — a slot table has to be
// mutable by someone holding one secret — because recomputing this MAC needs
// the master key, and unwrapping any one slot yields the master key.

/** v3 §5.1. `HKDF-SHA-256(ikm = master_key, salt = "", info = "keymaker.v3.slot-table")`. */
async function slotTableKey(master: Uint8Array): Promise<Uint8Array> {
  const hkdfKey = await crypto.subtle.importKey("raw", master as BufferSource, "HKDF", false, ["deriveBits"]);
  // The empty salt is written out rather than omitted, matching the reference:
  // RFC 5869 substitutes HashLen zeros for an absent salt and HMAC zero-pads a
  // short key to the block size, so an empty salt and a 32-zero-byte salt give
  // the same PRK. Saying so beats making a second implementer derive it.
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: EMPTY as BufferSource, info: INFO_SLOT_TABLE as BufferSource },
    hkdfKey,
    SLOT_TABLE_MAC_LEN * 8
  );
  return new Uint8Array(bits);
}

/**
 * v3 §5.1. `HMAC-SHA-256` over `core_header ‖ slot_count ‖ every slot record`.
 *
 * Whole records, not just prefixes. The wrapped key and its tag are already
 * authenticated by the slot itself, so covering them adds no cryptographic
 * strength — it adds simplicity. "Every byte of the table, in order" has no
 * edge cases, and it pins slot order as a side effect.
 */
async function computeSlotTableMac(
  coreBytes: Uint8Array,
  records: Uint8Array[],
  master: Uint8Array
): Promise<Uint8Array> {
  const tableKey = await slotTableKey(master);
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      tableKey as BufferSource,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const msg = concat([coreBytes, new Uint8Array([records.length]), ...records]);
    return new Uint8Array(await crypto.subtle.sign("HMAC", key, msg as BufferSource));
  } finally {
    secureErase(tableKey);
  }
}

/**
 * v3 §5.2. True/false for a v3 container, **null for a v2 one** — which has no
 * MAC to check, and about which nothing is therefore claimed.
 *
 * Three states rather than a bool on purpose. Collapsing null into true would
 * have every v2 container assert an assurance the format cannot give: v2's
 * table is strippable and the strip is undetectable.
 */
async function verifySlotTable(parsed: Keym2Head, master: Uint8Array): Promise<boolean | null> {
  if (parsed.slotTableMac === null) return null;
  const expected = await computeSlotTableMac(parsed.coreBytes, parsed.records, master);
  // Constant-time. Not because a timing signal here is worth much — reaching
  // this point requires having already unwrapped a slot — but because a MAC
  // comparison written the other way gets copied somewhere it does matter.
  let diff = expected.length ^ parsed.slotTableMac.length;
  for (let i = 0; i < expected.length && i < parsed.slotTableMac.length; i++) {
    diff |= (expected[i] as number) ^ (parsed.slotTableMac[i] as number);
  }
  secureErase(expected);
  return diff === 0;
}

const SLOT_TABLE_CHANGED_WRITE =
  "This backup's list of unlock methods has changed since it was created, so Keymaker will not edit it. " +
  "Making a change now would re-sign the altered list and permanently destroy the evidence that it was altered. " +
  "The backup itself is untouched and still opens: unlock it, and save a fresh copy instead.";

/**
 * v3 §5.3 step 2. Refuse to rewrite a slot table that does not verify, and
 * erase the master key on the way out.
 *
 * The deliberate opposite of §5.2, for a reason that is about who pays. A
 * *reader* that refuses costs someone their plaintext, so it reports instead
 * and hands the data over. A *writer* that refuses costs one edit that can be
 * made another way; a writer that proceeds signs the attacker's table with the
 * real key, and is irreversible.
 *
 * Without this, v3 detects a strip only until the victim next uses the app.
 * The owner is the one person who can still open a container whose heir slot
 * was removed — their own slot is the one left — so the owner is the one whose
 * next enrolment launders it, and every reader afterwards is told the table is
 * authentic. Which it now is.
 *
 * `=== false` rather than a falsy test: `verifySlotTable` answers `null` for a
 * v2 container, which claims nothing and must keep the enrolment it always
 * allowed.
 */
async function requireAuthenticSlotTable(parsed: Keym2Head, master: Uint8Array): Promise<void> {
  if ((await verifySlotTable(parsed, master)) === false) {
    secureErase(master);
    throw new KeymakerError("invalid-input", SLOT_TABLE_CHANGED_WRITE);
  }
}


// ---------------------------------------------------------------------------
// Key derivation (§4)
// ---------------------------------------------------------------------------

/**
 * §4.1 `LP(x0) || LP(x1) || ...`, where `LP(x) = uint32_be(len(x)) || x`.
 *
 * Written straight into one buffer rather than as `concat(fields.map(lp))`.
 * The fields are secrets (a password, a share secret, a PRF output), and the
 * two-step form allocated a length-prefixed copy of each one that nobody held a
 * reference to and so nobody erased. One buffer means the caller's
 * `secureErase` on the result reaches every copy this function made.
 */
function lpConcat(fields: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(fields.reduce((n, f) => n + 4 + f.length, 0));
  const view = new DataView(out.buffer);
  let at = 0;
  for (const field of fields) {
    view.setUint32(at, field.length, false);
    out.set(field, at + 4);
    at += 4 + field.length;
  }
  return out;
}

/**
 * §4.2. 32 bytes regardless of the key file's size.
 *
 * This is the half of KM-05 that length prefixes alone do not solve, and it is
 * what makes a large key file free: the KDF sees 32 bytes, not 100 MB.
 *
 * Web Crypto has no streaming digest, so the domain string and the key file
 * have to be joined first, and that join is a complete copy of the key file.
 * Erased in a `finally`: it is half the key material, it is made once per slot
 * the walk attempts, and nothing else holds a reference to it.
 */
async function keyfileDigest(keyFile: Uint8Array): Promise<Uint8Array> {
  const input = concat([CTX_KEYFILE, keyFile]);
  try {
    return new Uint8Array(await crypto.subtle.digest("SHA-256", input as BufferSource));
  } finally {
    secureErase(input);
  }
}

/**
 * §4.1, the slot secret for `slot_type = 0x00`. Injective over
 * `(password, key file)` pairs.
 *
 * Worth being precise about what closes KM-05, because the obvious answer is
 * wrong: for this particular pair it is §4.2's *hashing*, not the length
 * prefixes. A fixed-width 32-byte field cannot slide, so `("ab","c")` and
 * `("a","bc")` differ either way. What `LP` buys is injectivity of the
 * concatenation as a whole, which is what keeps the encoding sound as fields
 * are added. (Established by a negative control on the Python reference:
 * stubbing `LP` to the identity left every injectivity test green.)
 *
 * The returned buffer is the caller's to erase, and it is the only copy of the
 * password bytes that survives this function. `normalized` and the key-file
 * digest are erased here, in a `finally` so a failed digest cannot skip it; the
 * same pattern as v1's `buildBaseMaterial`. This runs once per passphrase slot
 * the walk attempts, on every unlock and every enrolment.
 */
async function buildKdfInput(password: string, keyFile: Uint8Array | null): Promise<Uint8Array> {
  const normalized = textEncoder.encode(password.normalize("NFC"));
  let digest: Uint8Array | null = null;
  try {
    // "No key file" is LP("") rather than an omitted field — one shape, one code
    // path, and the absent case explicitly encoded. It cannot collide with a
    // present-but-empty key file, which hashes to 32 bytes.
    digest = keyFile ? await keyfileDigest(keyFile) : new Uint8Array(0);
    return lpConcat([CTX_KDF_INPUT, normalized, digest]);
  } finally {
    secureErase(normalized);
    secureErase(digest);
  }
}

/**
 * §4.6, the slot secret for `slot_type = 0x02`.
 *
 * Same shape as `buildKdfInput` with a different domain string, which is the
 * entire reason a 32-byte passphrase and a 32-byte share secret cannot collide
 * into the same slot key.
 */
function buildShamirInput(shareSecret: Uint8Array): Uint8Array {
  if (shareSecret.length !== MASTER_KEY_LEN) reject();
  return lpConcat([CTX_SHAMIR_INPUT, shareSecret]);
}

/** §4.7. WebAuthn's PRF extension returns 32 bytes. */
export const KEYM2_PRF_OUTPUT_LEN = 32;

/**
 * §4.7. The salt to hand the authenticator, derived from the slot's own salt
 * rather than stored beside it.
 *
 * Exported because the caller needs it *before* it has a PRF output: the salt
 * is an input the authenticator requires, so unlocking is "read the slot,
 * derive this, ask the key, then come back".
 */
export async function derivePrfSalt(slotSalt: Uint8Array): Promise<Uint8Array> {
  if (slotSalt.length !== SALT_LEN) reject();
  const baseKey = await crypto.subtle.importKey("raw", slotSalt as BufferSource, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0) as BufferSource,
      info: INFO_PRF_SALT as BufferSource,
    },
    baseKey,
    KEYM2_PRF_OUTPUT_LEN * 8
  );
  return new Uint8Array(bits);
}

/**
 * §4.7, the slot secret for `slot_type = 0x01`.
 *
 * Same shape as the other two, third domain string.
 */
function buildPasskeyInput(prfOutput: Uint8Array): Uint8Array {
  if (prfOutput.length !== KEYM2_PRF_OUTPUT_LEN) reject();
  return lpConcat([CTX_PASSKEY_INPUT, prfOutput]);
}

/**
 * What a slot is opened with. One buffer for every slot type but §4.8's, which
 * takes two: §4.1's kdf input, which the slot's KDF stretches, and the
 * reconstructed share secret, which it does not.
 */
type SlotSecret = Uint8Array | { kdfInput: Uint8Array; shareSecret: Uint8Array };

function eraseSlotSecret(secret: SlotSecret): void {
  if (secret instanceof Uint8Array) {
    secureErase(secret);
  } else {
    secureErase(secret.kdfInput);
    secureErase(secret.shareSecret);
  }
}

/**
 * §4.8. The stretched passphrase and the share secret combined by HKDF, under
 * their own domain string. The memory-hard cost is paid once, on the
 * passphrase; the share secret is 32 CSPRNG bytes and needs none.
 */
async function deriveBothSlotKey(
  kdfInput: Uint8Array,
  shareSecret: Uint8Array,
  salt: Uint8Array,
  kdf: Keym2KdfParams,
  operation: KdfMemoryOperation
): Promise<Uint8Array> {
  if (kdf.kdf === KEYM2_KDF_HKDF) reject();
  if (shareSecret.length !== MASTER_KEY_LEN) reject();
  const passphraseKey = await deriveSlotKey(kdfInput, salt, kdf, operation);
  const bothInput = lpConcat([CTX_BOTH_INPUT, passphraseKey, shareSecret]);
  try {
    return await deriveSlotKey(bothInput, salt, { kdf: KEYM2_KDF_HKDF });
  } finally {
    secureErase(passphraseKey);
    secureErase(bothInput);
  }
}

/**
 * §4.3 / §4.8. The slot key for a slot, from whichever secret it takes. The
 * reader's: `unwrapCandidates` is the only caller, and it rebuilds the message
 * for a lack of memory itself from what the whole walk saw.
 */
async function deriveSlotKeyFor(slot: Keym2Slot, secret: SlotSecret): Promise<Uint8Array> {
  if (slot.slotType === KEYM2_SLOT_TYPE_BOTH) {
    if (secret instanceof Uint8Array) reject();
    return deriveBothSlotKey(secret.kdfInput, secret.shareSecret, slot.salt, slot.kdf, "check");
  }
  if (!(secret instanceof Uint8Array)) reject();
  return deriveSlotKey(secret, slot.salt, slot.kdf, "check");
}

/**
 * §4.3. The slot key, from that slot's own KDF, salt and parameters.
 *
 * `operation` is only the sentence a lack of memory carries (§6.2). The default
 * is the writers', which are the callers that do not say: every writer derives
 * for a setting it chose, and the one reader passes `"check"`.
 */
async function deriveSlotKey(
  kdfInput: Uint8Array,
  salt: Uint8Array,
  kdf: Keym2KdfParams,
  operation: KdfMemoryOperation = "write"
): Promise<Uint8Array> {
  if (kdf.kdf === KEYM2_KDF_HKDF) {
    // §3.2. No cost parameters, because the secret this stretches is already 32
    // CSPRNG bytes and 2^256 does not get larger when multiplied by a work
    // factor. `parseKeym2Slot`'s pairing check is what guarantees this branch is
    // only reachable for a slot type whose secret has that property.
    const baseKey = await crypto.subtle.importKey("raw", kdfInput as BufferSource, "HKDF", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: salt as BufferSource, info: INFO_SLOT_KEY as BufferSource },
      baseKey,
      MASTER_KEY_LEN * 8
    );
    return new Uint8Array(bits);
  }
  if (kdf.kdf === KdfId.PBKDF2) {
    const baseKey = await crypto.subtle.importKey("raw", kdfInput as BufferSource, "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: salt as BufferSource, iterations: kdf.params.iterations, hash: "SHA-256" },
      baseKey,
      MASTER_KEY_LEN * 8
    );
    return new Uint8Array(bits);
  }
  return runArgon2id({
    password: kdfInput,
    salt,
    timeCost: kdf.params.timeCost,
    memoryKiB: kdf.params.memoryKiB,
    parallelism: kdf.params.parallelism,
    hashLength: MASTER_KEY_LEN,
    operation,
  });
}

interface AeadKeys {
  aesKey: CryptoKey | null;
  chachaKey: Uint8Array | null;
}

/**
 * §4.3. Chained mode expands a 32-byte key into two independent subkeys.
 *
 * "Zero salt" is passed as 32 explicit zero bytes. An empty salt would be
 * identical — RFC 5869 substitutes HashLen zeros, and HMAC pads a short key
 * with zeros to the block size — but writing it out means a second implementer
 * does not have to derive that to be sure they match.
 */
async function expandKeys(
  key: Uint8Array,
  cipher: CipherId,
  infoAes: Uint8Array,
  infoChacha: Uint8Array
): Promise<AeadKeys> {
  if (cipher === CipherId.AES_256_GCM) {
    const aesKey = await crypto.subtle.importKey("raw", key as BufferSource, { name: "AES-GCM" }, false, [
      "encrypt",
      "decrypt",
    ]);
    return { aesKey, chachaKey: null };
  }
  if (cipher === CipherId.CHACHA20_POLY1305) {
    return { aesKey: null, chachaKey: new Uint8Array(key) };
  }

  const hkdfKey = await crypto.subtle.importKey("raw", key as BufferSource, "HKDF", false, ["deriveBits"]);
  const expand = async (info: Uint8Array): Promise<Uint8Array> => {
    const bits = await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32) as BufferSource, info: info as BufferSource },
      hkdfKey,
      MASTER_KEY_LEN * 8
    );
    return new Uint8Array(bits);
  };
  const aesBytes = await expand(infoAes);
  const chachaBytes = await expand(infoChacha);
  const aesKey = await crypto.subtle.importKey("raw", aesBytes as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
  secureErase(aesBytes);
  return { aesKey, chachaKey: chachaBytes };
}

/** §4.3. The keys the chunks are sealed under. */
function payloadKeys(master: Uint8Array, cipher: CipherId): Promise<AeadKeys> {
  return expandKeys(master, cipher, INFO_AES, INFO_CHACHA);
}

/**
 * §4.3. The keys one slot's wrap is sealed under.
 *
 * Distinct info strings from `payloadKeys`. A collision would need the slot key
 * and the master key to be equal, and they cannot be — one is a KDF output and
 * the other is CSPRNG — but separating them costs nothing and means the
 * property holds without needing that argument. It is also invisible to every
 * round-trip test, since reusing the payload's strings is self-consistent;
 * byte equality against the reference is what actually pins it.
 */
function wrapKeys(slotKey: Uint8Array, cipher: CipherId): Promise<AeadKeys> {
  return expandKeys(slotKey, cipher, INFO_SLOT_AES, INFO_SLOT_CHACHA);
}

// ---------------------------------------------------------------------------
// Payload (§5)
// ---------------------------------------------------------------------------

/**
 * §5.2 `nonce_i = uint88_be(i) || final_flag`.
 *
 * Eleven bytes of counter, one flag byte. The counter cannot overflow within
 * any container this can produce: 2^88 chunks of 1 MiB is 2^108 bytes, so the
 * design checklist's "no counter overflow reachable" holds by construction
 * rather than by argument. JavaScript numbers only carry 53 bits safely, so
 * the low 6 bytes are written from the number and the high 5 stay zero — which
 * is exact for every index below 2^48, and an index that large is unreachable.
 *
 * Deterministic counter nonces are safe because the payload key is per
 * container: the master key is fresh CSPRNG for every container (§4.5), so no
 * (key, nonce) pair is ever reused. Before the slot amendment this rested on
 * the salt being fresh instead — see the document's §11.1.
 */
function nonceFor(index: number, isFinal: boolean): Uint8Array {
  if (!Number.isSafeInteger(index) || index < 0) reject();
  const nonce = new Uint8Array(12);
  // Write the index big-endian into bytes 5..10 (the low 48 bits of the
  // 88-bit counter); bytes 0..4 remain zero.
  let n = index;
  for (let i = 10; i >= 5; i--) {
    nonce[i] = n & 0xff;
    n = Math.floor(n / 256);
  }
  nonce[11] = isFinal ? 0x01 : 0x00;
  return nonce;
}

/**
 * §5.1, as amended. The number of chunks is `max(1, ceil(n / CHUNK_SIZE))` —
 * the fewest that can hold the plaintext.
 *
 * A plaintext whose length is a positive multiple of the chunk size therefore
 * ends with a **full** final chunk; no empty trailing chunk is emitted. That
 * sentence exists in the specification because the Python reference could not
 * be written without it: the original wording admitted both encodings, they
 * differ by a tag and in every subsequent nonce, and *both decode correctly* —
 * so only a byte-equality check between implementations can catch a
 * disagreement. A round-trip test inside one implementation cannot.
 */
// ---------------------------------------------------------------------------
// v4 §4: the padded stream
// ---------------------------------------------------------------------------

/** v4 §4.1, `uint64_be(L)`. */
const PAD_PREFIX_LEN = 8;
/** v4 §4.3, the smallest stream. */
const PAD_FLOOR = 256;

/** floor(log2 n) for a safe integer, exactly. `Math.log2` rounds 2^k − 1 up to
 *  k for large k, which would put such a length in the wrong bucket. */
function floorLog2(n: number): number {
  return n.toString(2).length - 1;
}

/**
 * v4 §4.2. The stream length for a prefixed plaintext of `n = 8 + L` bytes:
 * the floor at or below it, and above it Padmé — `n` rounded up to a multiple
 * of `2^(E − S)`, `E = floor(log2 n)`, `S = floor(log2 E) + 1`. A function of
 * the format, like the chunk size; the reader verifies it rather than trusting
 * the writer's arithmetic.
 */
export function keym2PaddedLen(n: number): number {
  if (!Number.isSafeInteger(n) || n < PAD_PREFIX_LEN) {
    throw new KeymakerError("invalid-input", "a padded stream carries at least its 8-byte prefix.");
  }
  if (n <= PAD_FLOOR) return PAD_FLOOR;
  const e = floorLog2(n);
  const s = floorLog2(e) + 1;
  const unit = 2 ** (e - s);
  return Math.ceil(n / unit) * unit;
}

// The padded stream is never materialised. v4 §4.1's construction happens a
// chunk at a time in `writeKeym2SlotsToSink`, and v4 §4.4's six steps in
// `openKeym2Stream`: steps 1-4 on chunk 0, step 5 on each chunk as it arrives,
// and step 6 is the window of each chunk that `drain` hands to its sink.

function chunkCount(plaintextLength: number): number {
  return Math.max(1, Math.ceil(plaintextLength / KEYM2_CHUNK_SIZE));
}

/**
 * Recover each chunk's plaintext length from the payload length alone.
 *
 * §6: "reject a payload whose length is not a valid chunk sequence for the
 * declared cipher's tag overhead." With chunks 0..m-1 where the first m-1 are
 * full:
 *
 *     payload = (m-1) * (CHUNK + tag) + r + tag,  0 <= r <= CHUNK
 *
 * so `divmod(payload - tag, CHUNK + tag)` gives m-1 and r directly, and a
 * remainder above CHUNK means a truncated or padded payload.
 */
function chunkLayout(payloadLength: number, tagOverhead: number): number[] {
  const { count, lastSize } = chunkGeometry(payloadLength, tagOverhead);
  const sizes = new Array<number>(count - 1).fill(KEYM2_CHUNK_SIZE);
  sizes.push(lastSize);
  return sizes;
}

/**
 * `chunkLayout` without the array: the chunk count and the last chunk's
 * plaintext size. Every chunk before the last is full. The streaming reader
 * takes this rather than a list, which for a large file would be one entry
 * per mebibyte of payload.
 */
function chunkGeometry(payloadLength: number, tagOverhead: number): { count: number; lastSize: number } {
  if (payloadLength < tagOverhead) reject();
  const stride = KEYM2_CHUNK_SIZE + tagOverhead;
  const rest = payloadLength - tagOverhead;
  const full = Math.floor(rest / stride);
  const remainder = rest - full * stride;
  if (remainder > KEYM2_CHUNK_SIZE) reject();
  return { count: full + 1, lastSize: remainder };
}

/** §5.4. Chained is AES inner, ChaCha outer, both under the same nonce —
 *  not a reuse, because the keys are independently derived. The slot wrap uses
 *  this same construction, which is why a chained container chains its wrap. */
async function seal(
  cipher: CipherId,
  keys: AeadKeys,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  if (cipher === CipherId.AES_256_GCM) {
    const out = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
      keys.aesKey!,
      plaintext as BufferSource
    );
    return new Uint8Array(out);
  }
  const { chacha20poly1305 } = await loadNoble();
  if (cipher === CipherId.CHACHA20_POLY1305) {
    return chacha20poly1305(keys.chachaKey!, nonce, aad).encrypt(plaintext);
  }
  const inner = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
    keys.aesKey!,
    plaintext as BufferSource
  );
  return chacha20poly1305(keys.chachaKey!, nonce, aad).encrypt(new Uint8Array(inner));
}

/**
 * §5.4. Chained verifies the outer layer before the inner one.
 *
 * Returns null rather than throwing, because the slot walk needs "this one did
 * not open" to be an ordinary outcome. Callers that have run out of slots — or
 * that are opening a payload chunk, where there is nothing else to try — turn
 * the null into a rejection themselves.
 */
async function open(
  cipher: CipherId,
  keys: AeadKeys,
  nonce: Uint8Array,
  blob: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array | null> {
  // Loaded outside the catch. Everything inside it is "this key does not open
  // this blob", which the caller turns into a wrong-password verdict; a cipher
  // that could not be *loaded* is not that, and swallowing it here made an
  // unreachable chunk report as an incorrect password. loadNoble() throws a
  // typed KeymakerError for that case, and it has to reach the user intact.
  const noble = cipher === CipherId.AES_256_GCM ? null : await loadNoble();
  try {
    if (cipher === CipherId.AES_256_GCM) {
      const out = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
        keys.aesKey!,
        blob as BufferSource
      );
      return new Uint8Array(out);
    }
    const { chacha20poly1305 } = noble!;
    if (cipher === CipherId.CHACHA20_POLY1305) {
      return chacha20poly1305(keys.chachaKey!, nonce, aad).decrypt(blob);
    }
    const inner = chacha20poly1305(keys.chachaKey!, nonce, aad).decrypt(blob);
    const out = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
      keys.aesKey!,
      inner as BufferSource
    );
    return new Uint8Array(out);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// The envelope (§4.3)
// ---------------------------------------------------------------------------

/** §4.3. Seal the master key under one slot's key. */
async function wrapMasterKey(
  cipher: CipherId,
  slotKey: Uint8Array,
  masterKey: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  const keys = await wrapKeys(slotKey, cipher);
  try {
    return await seal(cipher, keys, WRAP_NONCE, masterKey, aad);
  } finally {
    secureErase(keys.chachaKey);
  }
}

/**
 * What the caller can offer a slot: a passphrase, a set of shares, or both.
 *
 * Both is the ordinary inheritance shape — slot 0 the owner's password, slot 1
 * the heirs' share set — and either alone must be enough.
 */
export interface Keym2Secrets {
  password?: string | undefined;
  keyFile?: Uint8Array | null | undefined;
  shares?: string[] | undefined;
  /** §4.7. 32 bytes from the authenticator, for this slot's derived salt. */
  prfOutput?: Uint8Array | undefined;
}

/**
 * The Shamir module, loaded on first use and typed when it cannot be.
 *
 * On the worker path this is bundled inline and cannot fail. On the main-thread
 * fallback it is a separate chunk, and a chunk can be unreachable: offline
 * before the precache has landed, or a deploy that moved under the page. The
 * bare `import()` rejected with the browser's own error, `decryptData` passed it
 * through untyped, and the UI reported "the password or key file may be
 * incorrect" for a share set that was never read. Same failure, same answer as
 * `loadHashWasm` and `loadNoble`: a typed `dependency-unavailable` error, and the
 * rejection is not cached, so a later attempt imports again.
 *
 * Exported, like keymaker-crypto.ts's `loadKeym2`, so nothing else needs a bare
 * `import()` of the Shamir module; scripts/secret-erase-core-test.mjs fails on one.
 */
let shamirModulePromise: Promise<typeof import("./keym-v2-shamir")> | null = null;
export function loadShamir(): Promise<typeof import("./keym-v2-shamir")> {
  if (!shamirModulePromise) {
    shamirModulePromise = import("./keym-v2-shamir").catch((cause: unknown) => {
      shamirModulePromise = null;
      throw dependencyUnavailable("the recovery-share decoder", cause);
    });
  }
  return shamirModulePromise;
}

/**
 * §4.1 / §4.6. The slot secret this caller can offer *this* slot, or null if it
 * holds nothing of the kind the slot wants.
 *
 * This is the whole of what §4.6 changed about the read path. The walk below is
 * unchanged; only the question "what secret does this slot take" grew a second
 * answer.
 */
async function slotSecretFor(slot: Keym2Slot, secrets: Keym2Secrets): Promise<SlotSecret | null> {
  if (slot.slotType === SLOT_TYPE_PASSPHRASE) {
    if (secrets.password === undefined) return null;
    return buildKdfInput(secrets.password, secrets.keyFile ?? null);
  }

  if (slot.slotType === KEYM2_SLOT_TYPE_SHAMIR) {
    if (!secrets.shares || secrets.shares.length === 0) return null;
    // Outside the `try` below, deliberately: that `catch` means "these shares
    // do not fit this slot", and a module that failed to load says nothing
    // about the shares. `loadShamir` types the failure so it reaches the user
    // as a missing component rather than as a wrong password.
    const { combineShares, shareSetIdV2 } = await loadShamir();
    try {
      // Checked against *this* slot's salt, so a share set belonging to a
      // different Shamir slot declines rather than reconstructing a clean
      // secret that is simply the wrong one.
      const shareSecret = await combineShares(secrets.shares, await shareSetIdV2(slot.salt));
      try {
        return buildShamirInput(shareSecret);
      } finally {
        secureErase(shareSecret);
      }
    } catch {
      return null;
    }
  }

  if (slot.slotType === KEYM2_SLOT_TYPE_BOTH) {
    // §4.8: both, or this slot is not attempted, and the set id is compared in
    // full before anything is stretched, so shares for some other slot decline
    // here rather than after an Argon2id derivation on their behalf.
    if (secrets.password === undefined || !secrets.shares || secrets.shares.length === 0) return null;
    const { combineShares, shareSetIdV2 } = await loadShamir();
    let shareSecret: Uint8Array;
    try {
      shareSecret = await combineShares(secrets.shares, await shareSetIdV2(slot.salt));
    } catch {
      return null;
    }
    try {
      return { kdfInput: await buildKdfInput(secrets.password, secrets.keyFile ?? null), shareSecret };
    } catch (error) {
      secureErase(shareSecret);
      throw error;
    }
  }

  if (slot.slotType === KEYM2_SLOT_TYPE_PASSKEY) {
    if (!secrets.prfOutput) return null;
    // There is no equivalent of the Shamir set-id check, and there cannot be:
    // §4.7 stores nothing identifying the credential, so a PRF output from the
    // wrong passkey simply fails to unwrap. By §6 that is indistinguishable
    // from a wrong password — deliberately, and at the cost of never being able
    // to tell the user which of the two happened.
    if (secrets.prfOutput.length !== KEYM2_PRF_OUTPUT_LEN) return null;
    return buildPasskeyInput(secrets.prfOutput);
  }

  return null;
}

/**
 * Walk the slot table until one opens, returning the master key.
 *
 * §4.4 and finding F6: a slot is passed over when its type is not implemented,
 * when its reserved fields or parameters are bad, or when its secret is not the
 * one we hold. All three are the same event here — this slot did not open it —
 * and only exhausting the table is a failure.
 *
 * This stops at the first slot that unwraps. §4.4 does not require it to, and
 * attempting every slot regardless would hide *which* slot matched from an
 * observer timing the unlock. Eight Argon2id invocations to open a file that
 * opened on the first one is not a price worth paying to conceal an index from
 * someone already holding the container.
 */
/**
 * Every slot the caller's secrets open, in table order.
 *
 * A generator rather than a function returning the first, because the first is
 * not always the right one and the walk has to be resumable to find that out.
 *
 * §4.4's walk answers "which slot does this secret open?", but the question
 * `decryptKeym2` needs answered is "which slot yields the master key that opens
 * the *payload*?" — and those come apart. Splice a slot from a container whose
 * password you know in *ahead* of the victim's own, bump `slot_count`, and the
 * foreign slot unwraps first to the wrong master key; the payload then fails,
 * and a walk that stopped at the first unwrap rejects a container with a
 * perfectly good slot sitting at index 1. The victim types the correct password
 * and is told the backup does not open.
 *
 * v3 closes the way in: `container_id` is in the slot AAD, so a slot from
 * another container no longer unwraps at all. This is for v2, which stays
 * readable forever and has no such binding — and it is the right shape
 * regardless. "The key I got does not open the payload" has exactly one correct
 * response, and it is to keep looking.
 *
 * The cost is bounded by the budget already disclosed: the worst case was
 * always "try every slot", and this reaches it rather than exceeding it. Each
 * extra candidate adds one chunk-0 AEAD, which is not a KDF.
 *
 * The caller owns every yielded `master` and must erase it, including the ones
 * it discards.
 */
async function* unwrapCandidates(
  container: Keym2Head,
  secrets: Keym2Secrets
): AsyncGenerator<{ master: Uint8Array; slot: Keym2Slot }> {
  // §6.2: the most memory any slot declared and this device would not give.
  // Zero means no slot failed that way.
  let memoryShortKiB = 0;
  // §6.2, Precedence: has any slot unwrapped? The wrap is an AEAD under the key
  // derived from the secret supplied, so an unwrap proves the secret right for
  // that slot. A consumer that then asks for the next candidate has found that
  // the master key does not open the payload, which is the file's fault, and a
  // lack of memory elsewhere must not be reported over that.
  let unwrapped = false;

  for (const record of container.records) {
    const slot = parseKeym2Slot(record);
    if (slot === null) continue;

    const slotSecret = await slotSecretFor(slot, secrets);
    if (slotSecret === null) continue;

    // §4.4/F6: a slot that cannot be used disqualifies *itself*, never the
    // walk. Every other per-slot failure here is a `continue`; this one was an
    // exception that escaped decryptKeym2 entirely.
    //
    // §6 bounds memory_kib and parallelism independently, but Argon2id also
    // requires memory_kib >= 8 * parallelism. A slot declaring mem=1, p=8
    // passes every §6 check and then throws inside hash-wasm. So does a legal
    // mem=262144 slot on a device that cannot allocate it. Either way the
    // throw took the whole container with it: rewriting six bytes of slot 0
    // made a two-slot container permanently unopenable through the untouched,
    // valid slot 1 — the exact data-loss outcome the skip rule exists to
    // prevent, achievable by anyone who can write the file and needing no key.
    //
    // Also §6's indistinguishability: the raw "Memory size should be at least
    // 8 * parallelism." reached decryptData's callers.
    let slotKey: Uint8Array;
    try {
      slotKey = await deriveSlotKeyFor(slot, slotSecret);
    } catch (error) {
      eraseSlotSecret(slotSecret);
      // Two exceptions to the skip rule, and both are typed. The Argon2id
      // library failing to *load* is not a property of the slot, and skipping
      // every Argon2id slot on its account exhausts the walk and reports a
      // wrong password for a container that was never tried: loadHashWasm()
      // marks that case, and it ends the walk at once.
      //
      // The other is §6.2: Argon2id could not get the memory this slot
      // declares. That is not the slot's fault either, but unlike a missing
      // library it is not the container's: another slot may still open it, so
      // it is remembered and the walk goes on. It is reported only if the walk
      // ends with nothing opened, below.
      //
      // Everything else here is hash-wasm refusing the slot's own parameters,
      // which is the slot's problem alone, and stays indistinguishable from a
      // wrong password.
      if (isUserFacingError(error)) {
        if (error.code !== "kdf-memory-unavailable") throw error;
        memoryShortKiB = Math.max(memoryShortKiB, declaredMemoryKiB(slot));
      }
      continue;
    }
    // Unconditional. This was guarded on Shamir-or-passkey, which left the one
    // case that carries the password unerased: for a passphrase slot
    // `slotSecretFor` returns a fresh `buildKdfInput` allocation holding the
    // password bytes and the key-file digest, owned by nobody else, and one
    // copy was leaked per slot the walk attempted. The encrypt path has always
    // erased the same buffer — see `encryptKeym2WithExplicitSecrets` — so this
    // was an inconsistency rather than a decision.
    //
    // Safe for every branch: each iteration builds its own, so there is no
    // shared buffer a later slot could need.
    eraseSlotSecret(slotSecret);
    const keys = await wrapKeys(slotKey, container.core.cipher);
    let master: Uint8Array | null;
    try {
      master = await open(
        container.core.cipher,
        keys,
        WRAP_NONCE,
        slot.wrappedKey,
        slotAad(container.coreBytes, record)
      );
    } finally {
      secureErase(keys.chachaKey);
      secureErase(slotKey);
    }
    if (master !== null && master.length === MASTER_KEY_LEN) {
      unwrapped = true;
      yield { master, slot };
    } else if (master !== null) {
      secureErase(master);
    }
  }

  // The table is exhausted, which only a consumer that has not found its slot
  // ever sees: one that stops at a candidate never reaches this line. §6.2: if a
  // slot was not tried for want of memory and no slot unwrapped, nothing has
  // judged the file and the secret has not been checked against every way in, so
  // the ordinary "Decryption failed." its caller would raise next would be a
  // verdict nobody reached. If a slot did unwrap, the secret was right and the
  // file is not, which is that ordinary failure. The report depends on the
  // slot's declared memory, this device and which slots were attempted, never on
  // the value of the secret.
  if (memoryShortKiB > 0 && !unwrapped) throw kdfMemoryUnavailable(memoryShortKiB, "check");
}

/**
 * What a slot declares to need for Argon2id, as a number that is safe to compare.
 *
 * Zero for a slot that declares no memory (PBKDF2, HKDF) and for anything that
 * is not a positive finite number. A non-number must never reach `Math.max`:
 * `NaN` wins every comparison silently, and the walk would then fail to report
 * a real lack of memory on a *later* Argon2id slot (§6.2).
 */
function declaredMemoryKiB(slot: Keym2Slot): number {
  if (slot.kdf.kdf !== KdfId.ARGON2ID) return 0;
  const kib = slot.kdf.params.memoryKiB;
  return Number.isFinite(kib) && kib > 0 ? kib : 0;
}

/**
 * The first slot the caller's secrets open whose key opens this payload.
 *
 * What the enrolment paths want: the container's own master key, confirmed
 * against chunk 0 the way `decryptKeym2` confirms its candidates.
 */
async function unwrapMasterKey(
  container: Keym2Container,
  secrets: Keym2Secrets
): Promise<{ master: Uint8Array; slot: Keym2Slot }> {
  // §4.4, "A master key is recovered only when it opens the payload". This
  // took the first candidate, on the reasoning above that any unwrap proves
  // the caller may edit the container. It proves the caller knows *a*
  // password, not that the key belongs here: behind a slot spliced in from
  // another v2 container, enrolment wrapped a new share set around that other
  // container's key, and every share printed for this one opened nothing.
  for await (const candidate of unwrapCandidates(container, secrets)) {
    if (await opensFirstChunk(container, candidate.master)) return candidate;
    secureErase(candidate.master);
  }
  reject();
}

/** §4.4: does this candidate master key open chunk 0 of this container? */
async function opensFirstChunk(container: Keym2Container, master: Uint8Array): Promise<boolean> {
  let sizes: number[];
  try {
    sizes = chunkLayout(container.payload.length, container.core.tagOverhead);
  } catch {
    return false;
  }
  const firstLen = (sizes[0] as number) + container.core.tagOverhead;
  const firstBlob = container.payload.subarray(0, firstLen);
  if (firstBlob.length !== firstLen) return false;
  const keys = await payloadKeys(master, container.core.cipher);
  try {
    const first = await open(
      container.core.cipher,
      keys,
      nonceFor(0, sizes.length === 1),
      firstBlob,
      container.coreBytes
    );
    if (first === null) return false;
    secureErase(first);
    return true;
  } finally {
    secureErase(keys.chachaKey);
  }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/** Optional local presentation observer. A stage is never a success signal. */
export type WriteStage = "deriving" | "wrapping" | "sealing";
export interface WriteObserver {
  onWriteStage?: ((stage: WriteStage) => void) | undefined;
}

function signalWrite(observer: WriteObserver, stage: WriteStage): void {
  // A disconnected display must never interrupt the writer.
  try { observer.onWriteStage?.(stage); } catch { /* no effect on the container */ }
}

export interface Keym2Options extends WriteObserver {
  kdf: KdfParams;
  cipher: CipherId;
  /** See `KeymakerOptions.enforceWritePolicy`: the conformance bridge's opt-out. */
  enforceWritePolicy?: boolean;
}

// ---------------------------------------------------------------------------
// Streaming: byte sources and sinks
// ---------------------------------------------------------------------------
//
// One writer and one reader, parameterised by where the bytes come from and
// where they go. The in-memory API below is these two with a source over a
// Uint8Array and a sink that assembles one buffer, so every byte-equality gate
// that exercises `encryptKeym2*` and `decryptKeym2` (crosstest2, the published
// vectors, the frozen corpus) exercises the streaming core too.

/**
 * Where a writer reads its plaintext from, or a reader its container.
 *
 * `length` is known before the first read. v4 §4.5 needs that of a writer — the
 * length prefix is sealed into chunk 0 — and a reader needs it to compute the
 * chunk layout before it derives anything (§6).
 */
export interface Keym2ByteSource {
  readonly length: number;
  /**
   * Exactly `length` bytes at `offset`, in a fresh buffer the caller owns and
   * may erase; throws otherwise. The writer erases every buffer it reads, which
   * is why a source over memory must copy.
   */
  read(offset: number, length: number): Promise<Uint8Array>;
}

/**
 * Where a writer puts the container, or a reader the plaintext.
 *
 * Called in order, and the next call waits for this one to settle. Ownership
 * of `bytes` passes to the sink: the core never reads, reuses or erases a
 * buffer once it has handed it over, so a sink may keep it or erase it.
 */
export interface Keym2ByteSink {
  write(bytes: Uint8Array): Promise<void>;
}

/** What a streaming writer reports once the last chunk has been handed to the sink. */
export interface Keym2WriteSummary {
  /** Total bytes handed to the sink, header included. */
  bytes: number;
  /**
   * Container bytes [0, payload_offset): the header, the v3 MAC and the slot
   * records. The writer's own copy, not the buffer the sink was given.
   */
  head: Uint8Array;
}

function inRange(offset: number, length: number, total: number): boolean {
  return (
    Number.isSafeInteger(offset) && Number.isSafeInteger(length) && offset >= 0 && length >= 0 && offset + length <= total
  );
}

/**
 * A source over bytes already in memory. Every read is a copy, because the
 * writer erases what it reads and the bytes are the caller's.
 */
export function bytesSource(data: Uint8Array): Keym2ByteSource {
  return {
    length: data.length,
    async read(offset: number, length: number): Promise<Uint8Array> {
      if (!inRange(offset, length, data.length)) {
        throw new Error("KEYM: a read past the end of the input.");
      }
      return data.slice(offset, offset + length);
    },
  };
}

/**
 * A source over a container already in memory, for `decryptKeym2` only.
 *
 * Unlike `bytesSource` it hands out views, not copies. That breaks the source
 * contract's "fresh buffer the caller may erase" on purpose, and is safe for
 * one reason: the reader never erases or writes what it reads. Ciphertext is
 * not a secret, and the caller's container must come back unchanged.
 *
 * A read past the end is §6's generic rejection, as a short container always
 * was; the layout is computed from the length, so the reader never asks.
 */
function containerViewSource(data: Uint8Array): Keym2ByteSource {
  return {
    length: data.length,
    async read(offset: number, length: number): Promise<Uint8Array> {
      if (!inRange(offset, length, data.length)) reject();
      return data.subarray(offset, offset + length);
    },
  };
}

const UNREADABLE_INPUT =
  "The file could not be read to the end, so nothing was saved. " +
  "It may have been moved, changed or removed while Keymaker was reading it. Choose it again and retry.";

/**
 * A source over a `Blob` or `File`, read a range at a time.
 *
 * A read that fails or comes back short — the file was moved, truncated or
 * revoked while it was being read — is a typed `invalid-input` error saying so,
 * never the generic decryption failure: the container was not judged, and
 * telling someone their password is wrong because their disk went away sends
 * them looking in the wrong place.
 */
export function blobSource(blob: Blob): Keym2ByteSource {
  return {
    length: blob.size,
    async read(offset: number, length: number): Promise<Uint8Array> {
      if (!inRange(offset, length, blob.size)) throw new KeymakerError("invalid-input", UNREADABLE_INPUT);
      let bytes: ArrayBuffer;
      try {
        bytes = await blob.slice(offset, offset + length).arrayBuffer();
      } catch {
        throw new KeymakerError("invalid-input", UNREADABLE_INPUT);
      }
      if (bytes.byteLength !== length) throw new KeymakerError("invalid-input", UNREADABLE_INPUT);
      return new Uint8Array(bytes);
    },
  };
}

/**
 * The exact size of the container a writer produces: header, slot table, and
 * one tag (two for chained) per chunk of the stream — the plaintext for v2 and
 * v3, v4 §4.1's padded stream for v4. A caller sizes its destination from this
 * before anything is derived.
 */
export function keym2ContainerLength(
  version: number,
  cipher: CipherId,
  slotCount: number,
  plaintextLength: number
): number {
  if (!isKnownKeym2Version(version)) {
    throw new KeymakerError("invalid-input", `KEYM: unknown container version ${version}.`);
  }
  if (cipher !== CipherId.AES_256_GCM && cipher !== CipherId.CHACHA20_POLY1305 && cipher !== CipherId.CHAINED) {
    throw new KeymakerError("invalid-input", `KEYM: unknown cipher ${cipher}.`);
  }
  if (!Number.isInteger(slotCount) || slotCount < SLOT_COUNT_MIN || slotCount > KEYM2_MAX_SLOTS) {
    throw new KeymakerError("invalid-input", `A container holds 1 to ${KEYM2_MAX_SLOTS} slots.`);
  }
  if (!Number.isSafeInteger(plaintextLength) || plaintextLength < 0) {
    throw new KeymakerError("invalid-input", "KEYM: a plaintext length is a non-negative integer.");
  }
  const stream = keym2IsPadded(version) ? keym2PaddedLen(PAD_PREFIX_LEN + plaintextLength) : plaintextLength;
  return (
    keym2SlotTableOffset(version) +
    slotCount * keym2SlotLen(cipher) +
    stream +
    chunkCount(stream) * tagOverheadFor(cipher)
  );
}

/**
 * The sink the in-memory writers hand the streaming core: one buffer, sized
 * by `keym2ContainerLength` from the head it receives first (version, cipher
 * and slot count are all in it), and filled in order.
 *
 * Sized on the first write rather than up front so that nothing about the
 * order in which a writer refuses bad input changes: by the time the head
 * exists, every check the writer makes has passed.
 */
function containerCollector(plaintextLength: number): { sink: Keym2ByteSink; take(): Uint8Array } {
  let out: Uint8Array | null = null;
  let at = 0;
  return {
    sink: {
      async write(bytes: Uint8Array): Promise<void> {
        if (out === null) {
          const version = bytes[4] as number;
          out = new Uint8Array(
            keym2ContainerLength(
              version,
              bytes[5] as CipherId,
              bytes[keym2SlotCountOffset(version)] as number,
              plaintextLength
            )
          );
        }
        if (at + bytes.length > out.length) throw new Error("KEYM: the writer overran the container length.");
        out.set(bytes, at);
        at += bytes.length;
      },
    },
    take(): Uint8Array {
      if (out === null || at !== out.length) throw new Error("KEYM: the writer stopped short of the container length.");
      return out;
    },
  };
}

/**
 * Encrypt into a KEYM v2 container with a single passphrase slot.
 *
 * The master key and the slot salt are both freshly generated here. §4.5 makes
 * master-key freshness the load-bearing requirement — nonces are a
 * deterministic counter (§5.2), so reusing a master key reuses every nonce in
 * the container. See `encryptKeym2WithExplicitSecrets` for the one caller that
 * needs otherwise.
 *
 * `encryptKeym2ToSink` over the plaintext, assembled into one buffer.
 */
export async function encryptKeym2(
  plaintext: Uint8Array,
  password: string,
  keyFile: Uint8Array | null,
  options: Keym2Options,
  version: number = KEYM2_VERSION
): Promise<Uint8Array> {
  const out = containerCollector(plaintext.length);
  await encryptKeym2ToSink(bytesSource(plaintext), password, keyFile, options, out.sink, version);
  return out.take();
}

/**
 * `encryptKeym2`, reading the plaintext from `source` and handing the
 * container to `sink`: the header and slot table as one write, then one write
 * per sealed chunk. Nothing about the container's bytes depends on which of
 * the two is used.
 *
 * A sink that throws stops the write, and the error reaches the caller as
 * itself; the master key and every buffer read are erased either way. What the
 * sink already holds is a prefix of a container, not a container, and is the
 * caller's to discard.
 */
export async function encryptKeym2ToSink(
  source: Keym2ByteSource,
  password: string,
  keyFile: Uint8Array | null,
  options: Keym2Options,
  sink: Keym2ByteSink,
  version: number = KEYM2_VERSION
): Promise<Keym2WriteSummary> {
  const salt = new Uint8Array(SALT_LEN);
  crypto.getRandomValues(salt);
  const masterKey = new Uint8Array(MASTER_KEY_LEN);
  crypto.getRandomValues(masterKey);
  // v3 §4. Drawn once, here, and never changed for the life of the file — not
  // on enrolment, not on revocation. Not a secret, so it is not erased.
  const containerId = keym2HasAuthenticatedTable(version) ? new Uint8Array(CONTAINER_ID_LEN) : EMPTY;
  if (keym2HasAuthenticatedTable(version)) crypto.getRandomValues(containerId);
  try {
    return await encryptKeym2WithExplicitSecretsToSink(
      source,
      password,
      keyFile,
      options,
      salt,
      masterKey,
      sink,
      version,
      containerId
    );

  } finally {
    // This key opens every chunk in the container, and until now it was the
    // one secret the write path left behind: addShamirSlotKeym2,
    // addPasskeySlotKeym2 and decryptKeym2 all erase theirs, and encryption —
    // the path every container goes through — did not.
    //
    // Erased here rather than inside encryptKeym2WithExplicitSecrets because
    // ownership differs. That function takes the salt and master key from its
    // caller so conformance tests can pin exact bytes; erasing a buffer it was
    // lent would be a function destroying an argument it does not own. This
    // one generated the key two lines up, so it is the one that may destroy
    // it.
    //
    // `await` above is load-bearing: returning the promise directly would run
    // this `finally` before the encryption it is protecting had finished with
    // the key.
    secureErase(masterKey);
  }
}

/**
 * Encrypt with a caller-supplied salt and master key. **Conformance harnesses
 * only.**
 *
 * This exists because byte-equality against `reference/keym2.py` is the only
 * check that can catch a chunking, nonce or slot-layout disagreement — both
 * implementations decode each other's output happily even when they disagree
 * about how to write it, which is exactly the defect the reference found in
 * §5.1. Comparing bytes requires both values pinned.
 *
 * **Do not call this from application code.** §4.5 forbids it. Reusing a master
 * key reuses every (key, nonce) pair in the container, which for an AEAD means
 * recoverable plaintext and forgeable tags. `encryptKeym2` is the API.
 */
/**
 * The intermediates `docs/vectors/containers.json` prints, for
 * `scripts/vectors-test.mts`. The app never calls these through this object.
 * A third implementation is checked one stage at a time against the pack, and
 * these are the stages: a container that differs only after them has a wrap or
 * payload bug, and one that differs in them says which derivation is wrong.
 */
export const keym2VectorIntermediates = { buildKdfInput, deriveSlotKey, slotTableKey } as const;

export async function encryptKeym2WithExplicitSecrets(
  plaintext: Uint8Array,
  password: string,
  keyFile: Uint8Array | null,
  options: Keym2Options,
  salt: Uint8Array,
  masterKey: Uint8Array,
  version: number = KEYM2_VERSION,
  containerId: Uint8Array = EMPTY
): Promise<Uint8Array> {
  const out = containerCollector(plaintext.length);
  await encryptKeym2WithExplicitSecretsToSink(
    bytesSource(plaintext),
    password,
    keyFile,
    options,
    salt,
    masterKey,
    out.sink,
    version,
    containerId
  );
  return out.take();
}

/**
 * `encryptKeym2WithExplicitSecrets` over a source and a sink. **Conformance
 * harnesses only**, for the same reason and under the same §4.5 warning: a
 * caller-supplied master key that is ever reused reuses every (key, nonce)
 * pair in the container, which for an AEAD means recoverable plaintext and
 * forgeable tags. `encryptKeym2ToSink` is the API.
 *
 * The salt and master key are the caller's and are not erased here.
 */
export async function encryptKeym2WithExplicitSecretsToSink(
  source: Keym2ByteSource,
  password: string,
  keyFile: Uint8Array | null,
  options: Keym2Options,
  salt: Uint8Array,
  masterKey: Uint8Array,
  sink: Keym2ByteSink,
  version: number = KEYM2_VERSION,
  containerId: Uint8Array = EMPTY
): Promise<Keym2WriteSummary> {
  if (!password) {

    throw new KeymakerError("credential-required", "A password is required for encryption.");
  }
  if (salt.length !== SALT_LEN) {
    throw new KeymakerError("invalid-input", "KEYM v2 requires a 32-byte salt.");
  }
  if (masterKey.length !== MASTER_KEY_LEN) {
    throw new KeymakerError("invalid-input", "KEYM v2 requires a 32-byte master key.");
  }
  validateKdfParams(options.kdf, writeMode(options));

  if (!isKnownKeym2Version(version)) {
    throw new KeymakerError("invalid-input", `KEYM: unknown container version ${version}.`);
  }
  const prefix = packSlotPrefix(options.kdf, keyFile ? SLOT_FLAG_KEYFILE : 0, salt);
  return writeKeym2ToSink(source, options, masterKey, version, containerId, prefix, sink, async () => {
    // `finally`, not a trailing call: `kdfInput` holds the NFC password bytes and
    // the key-file digest, and `deriveSlotKey` throws on reachable input — an
    // Argon2id slot at §6's memory ceiling on a device that cannot allocate it,
    // which the *decrypt* walk was specifically hardened against. On that path
    // the buffer survived the throw. The unlock walk has always used `catch`
    // here; the write paths were the inconsistency.
    const kdfInput = await buildKdfInput(password, keyFile);
    try {
      return await deriveSlotKey(kdfInput, salt, options.kdf);
    } finally {
      secureErase(kdfInput);
    }
  });
}

/**
 * A single-slot container: the core header, one slot built from `prefix` and
 * the key `slotKey()` derives, and the payload under `masterKey`.
 *
 * Shared by the passphrase writer and §4.8's, which differ only in the slot's
 * type byte and how its key is derived. Both prefixes go through the reader's
 * own validators first.
 */
async function writeKeym2ToSink(
  source: Keym2ByteSource,
  options: Keym2Options,
  masterKey: Uint8Array,
  version: number,
  containerId: Uint8Array,
  prefix: Uint8Array,
  sink: Keym2ByteSink,
  slotKey: () => Promise<Uint8Array>
): Promise<Keym2WriteSummary> {
  return writeKeym2SlotsToSink(source, options, masterKey, version, containerId, [{ prefix, slotKey }], sink);
}

/** One slot to write: its prefix, and how to derive the key that wraps the master key into it. */
interface Keym2SlotSpec {
  prefix: Uint8Array;
  slotKey: () => Promise<Uint8Array>;
}

/**
 * A container with every slot in `slots`, in that order, all wrapping the same
 * master key, and the payload under it. The one writer: every `encryptKeym2*`
 * function, in memory or streaming, ends here.
 *
 * The bytes are exactly those of writing the first slot and enrolling the rest
 * one by one: a slot's wrap is keyed and authenticated by nothing but its own
 * prefix and the core header, the payload never depends on the table, and the
 * v3 MAC is computed once over the finished table either way. What differs is
 * the work. Enrolling a slot into an existing container first has to open it,
 * which means deriving the password again; here the master key is still in
 * hand, so each credential is derived once (roadmap 9.3).
 *
 * ## Streaming
 *
 * The head — core header, `slot_count`, the v3 MAC and every slot record — is
 * complete before the first chunk is sealed, so it goes to the sink as one
 * write, followed by one write per sealed chunk. The plaintext is read one
 * chunk at a time, and for v4 chunk `i` of the padded stream is assembled
 * from the 8-byte length prefix, the plaintext range it covers and zeros up to
 * the padded length; the whole padded stream never exists. `L` is
 * `source.length`, known before chunk 0 is sealed, as v4 §4.5 requires.
 *
 * Every buffer read and every assembled chunk is erased once its chunk is
 * sealed, and in a `finally` if the source, the AEAD or the sink throws. The
 * master key is the caller's (roadmap 9.4) and is not erased here.
 */
async function writeKeym2SlotsToSink(
  source: Keym2ByteSource,
  options: Keym2Options,
  masterKey: Uint8Array,
  version: number,
  containerId: Uint8Array,
  slots: Keym2SlotSpec[],
  sink: Keym2ByteSink
): Promise<Keym2WriteSummary> {
  const { cipher } = options;
  if (!isKnownKeym2Version(version)) {
    throw new KeymakerError("invalid-input", `KEYM: unknown container version ${version}.`);
  }
  const coreBytes = packCoreHeader(cipher, 0, version, containerId);

  // Round-trip both through the reader's own validators. A writer that can emit
  // a container its own parser rejects is a bug worth catching here rather than
  // in someone's backup.
  //
  // The filler after the core header has to reach the version's slot-table
  // offset, not v2's: a v3 header followed by one byte is shorter than
  // `parseKeym2CoreHeader` requires, and would fail this self-check for a
  // reason that has nothing to do with the header being wrong.
  parseKeym2CoreHeader(concat([coreBytes, new Uint8Array(keym2SlotTableOffset(version) - coreBytes.length)]));

  if (slots.length < 1 || slots.length > KEYM2_MAX_SLOTS) {
    throw new KeymakerError("invalid-input", `A container holds 1 to ${KEYM2_MAX_SLOTS} slots.`);
  }
  // Every prefix is checked before any key is derived, so a slot the writer
  // would refuse costs nothing.
  for (const { prefix } of slots) {
    if (parseKeym2Slot(concat([prefix, new Uint8Array(MASTER_KEY_LEN + tagOverheadFor(cipher))])) === null) {
      throw new KeymakerError("invalid-input", "KEYM v2 refused to write a slot its own parser rejects.");
    }
  }
  // v4 §4.1: what gets chunked is the padded stream, not the plaintext. Its
  // length is a function of L alone, and refused here, before any derivation,
  // if it cannot be represented.
  const plaintextLength = source.length;
  if (!Number.isSafeInteger(plaintextLength) || plaintextLength < 0) {
    throw new KeymakerError("invalid-input", "KEYM: a plaintext length is a non-negative integer.");
  }
  const padded = keym2IsPadded(version);
  const streamLength = padded ? keym2PaddedLen(PAD_PREFIX_LEN + plaintextLength) : plaintextLength;

  const records: Uint8Array[] = [];
  // One signal per boundary, independent of the number of access methods.
  signalWrite(options, "deriving");
  for (const { prefix, slotKey } of slots) {
    const key = await slotKey();
    try {
      if (records.length === 0) signalWrite(options, "wrapping");
      records.push(concat([prefix, await wrapMasterKey(cipher, key, masterKey, concat([coreBytes, prefix]))]));
    } finally {
      secureErase(key);
    }
  }

  const keys = await payloadKeys(masterKey, cipher);
  // The two plaintext-bearing buffers a chunk can be in, held here so the
  // `finally` reaches whichever exists when something throws.
  let piece: Uint8Array | null = null;
  let chunk: Uint8Array | null = null;
  try {
    const count = chunkCount(streamLength);
    // v3 §3 puts the MAC between slot_count and the table. It is computed over
    // the finished record, so the table has to exist before the head does.
    const headParts: Uint8Array[] = [coreBytes, new Uint8Array([records.length])];
    if (keym2HasAuthenticatedTable(version)) {
      headParts.push(await computeSlotTableMac(coreBytes, records, masterKey));
    }
    const head = concat([...headParts, ...records]);
    // The sink owns `head` from here and may erase it; the summary keeps its own.
    const summaryHead = head.slice();
    await sink.write(head);
    let written = summaryHead.length;
    signalWrite(options, "sealing");

    for (let i = 0; i < count; i++) {
      const start = i * KEYM2_CHUNK_SIZE;
      const end = Math.min(start + KEYM2_CHUNK_SIZE, streamLength);
      if (padded) {
        // v4 §4.1, `uint64_be(L) ‖ plaintext ‖ zeros`, one chunk's window of
        // it. A fresh buffer is already zero, so only the prefix and the
        // plaintext have to be written. P ≥ 256, so chunk 0 holds the whole
        // prefix and no other chunk holds any of it.
        chunk = new Uint8Array(end - start);
        if (i === 0) {
          new DataView(chunk.buffer, chunk.byteOffset, PAD_PREFIX_LEN).setBigUint64(0, BigInt(plaintextLength), false);
        }
        const from = Math.max(start, PAD_PREFIX_LEN);
        const to = Math.min(end, PAD_PREFIX_LEN + plaintextLength);
        if (to > from) {
          piece = await source.read(from - PAD_PREFIX_LEN, to - from);
          if (piece.length !== to - from) throw new KeymakerError("invalid-input", UNREADABLE_INPUT);
          chunk.set(piece, from - start);
          secureErase(piece);
          piece = null;
        }
      } else {
        chunk = await source.read(start, end - start);
        if (chunk.length !== end - start) throw new KeymakerError("invalid-input", UNREADABLE_INPUT);
      }
      const sealed = await seal(cipher, keys, nonceFor(i, i === count - 1), chunk, coreBytes);
      secureErase(chunk);
      chunk = null;
      written += sealed.length;
      await sink.write(sealed);
    }
    return { bytes: written, head: summaryHead };
  } finally {
    secureErase(keys.chachaKey);
    secureErase(piece);
    secureErase(chunk);
  }
}

/**
 * §4.8. A container whose only slot takes the passphrase **and** `k` of the
 * `n` shares returned.
 *
 * §4.8 lets this slot stand alone, and this writes that case because it is the
 * case the type exists for: with a plain passphrase slot beside it the shares
 * would be decoration. What it costs is the caller's to show before calling: a
 * forgotten passphrase, or fewer than `k` strips, loses the backup.
 *
 * `explicit` pins the random inputs, for the conformance bridge only (§4.5).
 */
export async function encryptKeym2WithSharesRequired(
  plaintext: Uint8Array,
  password: string,
  keyFile: Uint8Array | null,
  options: Keym2Options,
  threshold: number,
  count: number,
  version: number = KEYM2_VERSION,
  explicit?: Keym2SharesRequiredExplicit
): Promise<Keym2ShareSet> {
  const out = containerCollector(plaintext.length);
  const { shares } = await encryptKeym2WithSharesRequiredToSink(
    bytesSource(plaintext),
    password,
    keyFile,
    options,
    threshold,
    count,
    out.sink,
    version,
    explicit
  );
  return { container: out.take(), shares };
}

/** The random inputs `encryptKeym2WithSharesRequired` lets the conformance bridge pin (§4.5). */
interface Keym2SharesRequiredExplicit {
  salt?: Uint8Array;
  masterKey?: Uint8Array;
  containerId?: Uint8Array;
  shareSecret?: Uint8Array;
  coefficients?: Uint8Array;
}

/**
 * `encryptKeym2WithSharesRequired` over a source and a sink. The shares are
 * encoded only once the last chunk has been handed to the sink, so a write
 * that failed returns none.
 */
export async function encryptKeym2WithSharesRequiredToSink(
  source: Keym2ByteSource,
  password: string,
  keyFile: Uint8Array | null,
  options: Keym2Options,
  threshold: number,
  count: number,
  sink: Keym2ByteSink,
  version: number = KEYM2_VERSION,
  explicit?: Keym2SharesRequiredExplicit
): Promise<Keym2WriteSummary & { shares: string[] }> {
  if (!password) {
    throw new KeymakerError("credential-required", "A password is required for encryption.");
  }
  validateKdfParams(options.kdf, writeMode(options));
  const { shamirSplit, shareSetIdV2, encodeShareV2, SHARE_VALUE_LEN } = await loadShamir();

  const salt = explicit?.salt ?? crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const masterKey = explicit?.masterKey ?? crypto.getRandomValues(new Uint8Array(MASTER_KEY_LEN));
  const containerId =
    explicit?.containerId ??
    (keym2HasAuthenticatedTable(version) ? crypto.getRandomValues(new Uint8Array(CONTAINER_ID_LEN)) : EMPTY);
  const shareSecret = explicit?.shareSecret ?? crypto.getRandomValues(new Uint8Array(SHARE_VALUE_LEN));
  if (salt.length !== SALT_LEN || masterKey.length !== MASTER_KEY_LEN || shareSecret.length !== SHARE_VALUE_LEN) {
    throw new KeymakerError("invalid-input", "KEYM v2 requires 32-byte salts and secrets.");
  }

  let parts: { index: number; value: Uint8Array }[] = [];
  try {
    // Split first: it validates k and n, and a refused split should cost
    // nothing, not an Argon2id derivation.
    parts = shamirSplit(shareSecret, threshold, count, explicit?.coefficients);
    const prefix = packSlotPrefix(options.kdf, keyFile ? SLOT_FLAG_KEYFILE : 0, salt, KEYM2_SLOT_TYPE_BOTH);
    const summary = await writeKeym2ToSink(
      source,
      options,
      masterKey,
      version,
      containerId,
      prefix,
      sink,
      async () => {
        const kdfInput = await buildKdfInput(password, keyFile);
        try {
          return await deriveBothSlotKey(kdfInput, shareSecret, salt, options.kdf, "write");
        } finally {
          secureErase(kdfInput);
        }
      }
    );
    const setId = await shareSetIdV2(salt);
    const shares: string[] = [];
    for (const part of parts) {
      shares.push(await encodeShareV2({ setId, threshold, index: part.index, value: part.value }));
    }
    return { ...summary, shares };
  } finally {
    // Every part's value, not only the ones the loop above reached: a write
    // that failed before it, or an encode that threw part-way, used to leave
    // all of them, or the rest, in the heap (Section 04).
    for (const part of parts) secureErase(part.value);
    if (!explicit?.shareSecret) secureErase(shareSecret);
    if (!explicit?.masterKey) secureErase(masterKey);
  }
}

/** The slots a new backup opens with besides its passphrase. See `encryptKeym2WithSlots`. */
export interface Keym2InitialSlots {
  /** §4.6. A k-of-n share set, any k of which open the backup on their own. */
  shamir?: { threshold: number; count: number } | undefined;
  /** §4.7. The authenticator's PRF output for `derivePrfSalt(salt)`, and that slot salt. */
  passkey?: { prfOutput: Uint8Array; salt: Uint8Array } | undefined;
}

/** The random inputs `encryptKeym2WithSlots` lets the conformance bridge pin (§4.5). */
interface Keym2SlotsExplicit {
  salt?: Uint8Array;
  masterKey?: Uint8Array;
  containerId?: Uint8Array;
  shareSalt?: Uint8Array;
  shareSecret?: Uint8Array;
  coefficients?: Uint8Array;
}

/**
 * A new backup with every way in it starts with, written in one operation
 * (roadmap 9.3, Section 05): a passphrase slot, then a share set, then a
 * passkey, in the order the enrolment path adds them.
 *
 * Writing the passphrase slot and then enrolling the others derived the
 * password once per slot, because each enrolment has to open the container to
 * reach its master key. Here the master key is generated in this function and
 * is still in hand, so the password is derived once, the share and passkey
 * slots take only their HKDF, and the bytes are exactly the enrolment path's
 * given the same random inputs. `test:slot-transaction` and `crosstest2.py`
 * both compare them.
 *
 * This is an OR of ways in. §4.8's password-and-shares slot is a different
 * composition and stays `encryptKeym2WithSharesRequired`; nothing here makes
 * one. Enrolling into an existing backup stays `addShamirSlotKeym2` and
 * `addPasskeySlotKeym2`, which need the unwrap this avoids.
 *
 * Everything that can be refused is refused before the password is derived:
 * the password, the KDF parameters, the version, the share threshold and
 * count, and the passkey's sizes.
 *
 * Ownership: the master key, the share secret, the coefficients and each
 * share value are this function's when it draws them, and are erased on every
 * exit. What `explicit` supplies (conformance only, §4.5) and the PRF output
 * are the caller's and are left untouched.
 */
export async function encryptKeym2WithSlots(
  plaintext: Uint8Array,
  password: string,
  keyFile: Uint8Array | null,
  options: Keym2Options,
  slots: Keym2InitialSlots,
  version: number = KEYM2_VERSION,
  explicit?: Keym2SlotsExplicit
): Promise<{ container: Uint8Array; shares?: string[] }> {
  const out = containerCollector(plaintext.length);
  const { shares } = await encryptKeym2WithSlotsToSink(
    bytesSource(plaintext),
    password,
    keyFile,
    options,
    slots,
    out.sink,
    version,
    explicit
  );
  return shares === undefined ? { container: out.take() } : { container: out.take(), shares };
}

/**
 * `encryptKeym2WithSlots` over a source and a sink, under the same ownership
 * rules. The shares are encoded only once the last chunk has been handed to
 * the sink: a write that failed returns no shares, so nobody is handed strips
 * for a backup that was never made.
 */
export async function encryptKeym2WithSlotsToSink(
  source: Keym2ByteSource,
  password: string,
  keyFile: Uint8Array | null,
  options: Keym2Options,
  slots: Keym2InitialSlots,
  sink: Keym2ByteSink,
  version: number = KEYM2_VERSION,
  explicit?: Keym2SlotsExplicit
): Promise<Keym2WriteSummary & { shares?: string[] }> {
  if (!password) {
    throw new KeymakerError("credential-required", "A password is required for encryption.");
  }
  validateKdfParams(options.kdf, writeMode(options));
  if (!isKnownKeym2Version(version)) {
    throw new KeymakerError("invalid-input", `KEYM: unknown container version ${version}.`);
  }
  if (slots.passkey) {
    if (slots.passkey.prfOutput.length !== KEYM2_PRF_OUTPUT_LEN) {
      throw new KeymakerError("invalid-input", "A WebAuthn PRF output is 32 bytes.");
    }
    if (slots.passkey.salt.length !== SALT_LEN) {
      throw new KeymakerError("invalid-input", "KEYM v2 requires a 32-byte salt.");
    }
  }
  const shamirModule = slots.shamir ? await loadShamir() : null;

  const salt = explicit?.salt ?? crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const shareSalt = slots.shamir ? explicit?.shareSalt ?? crypto.getRandomValues(new Uint8Array(SALT_LEN)) : null;
  const containerId =
    explicit?.containerId ??
    (keym2HasAuthenticatedTable(version) ? crypto.getRandomValues(new Uint8Array(CONTAINER_ID_LEN)) : EMPTY);
  if (salt.length !== SALT_LEN || (shareSalt !== null && shareSalt.length !== SALT_LEN)) {
    throw new KeymakerError("invalid-input", "KEYM v2 requires 32-byte salts.");
  }

  const masterKey = explicit?.masterKey ?? crypto.getRandomValues(new Uint8Array(MASTER_KEY_LEN));
  const shareSecret =
    slots.shamir && shamirModule
      ? explicit?.shareSecret ?? crypto.getRandomValues(new Uint8Array(shamirModule.SHARE_VALUE_LEN))
      : null;
  let parts: { index: number; value: Uint8Array }[] = [];
  try {
    if (masterKey.length !== MASTER_KEY_LEN) {
      throw new KeymakerError("invalid-input", "KEYM v2 requires a 32-byte master key.");
    }
    // Split before anything is derived: it validates k and n, and a refused
    // split should cost nothing.
    if (slots.shamir && shamirModule && shareSecret) {
      parts = shamirModule.shamirSplit(shareSecret, slots.shamir.threshold, slots.shamir.count, explicit?.coefficients);
    }

    const specs: Keym2SlotSpec[] = [
      {
        prefix: packSlotPrefix(options.kdf, keyFile ? SLOT_FLAG_KEYFILE : 0, salt),
        slotKey: async () => {
          // The one password derivation this backup's creation costs.
          const kdfInput = await buildKdfInput(password, keyFile);
          try {
            return await deriveSlotKey(kdfInput, salt, options.kdf);
          } finally {
            secureErase(kdfInput);
          }
        },
      },
    ];
    if (shareSalt && shareSecret) {
      specs.push({
        prefix: packSlotPrefix({ kdf: KEYM2_KDF_HKDF }, 0, shareSalt, KEYM2_SLOT_TYPE_SHAMIR),
        slotKey: async () => {
          const slotSecret = buildShamirInput(shareSecret);
          try {
            return await deriveSlotKey(slotSecret, shareSalt, { kdf: KEYM2_KDF_HKDF });
          } finally {
            secureErase(slotSecret);
          }
        },
      });
    }
    if (slots.passkey) {
      const { prfOutput, salt: passkeySalt } = slots.passkey;
      specs.push({
        prefix: packSlotPrefix({ kdf: KEYM2_KDF_HKDF }, 0, passkeySalt, KEYM2_SLOT_TYPE_PASSKEY),
        slotKey: async () => {
          const slotSecret = buildPasskeyInput(prfOutput);
          try {
            return await deriveSlotKey(slotSecret, passkeySalt, { kdf: KEYM2_KDF_HKDF });
          } finally {
            secureErase(slotSecret);
          }
        },
      });
    }

    const summary = await writeKeym2SlotsToSink(source, options, masterKey, version, containerId, specs, sink);

    if (!shareSalt || !shamirModule || !slots.shamir) return summary;
    // Encoded only once the container exists: a write that failed returns no
    // shares, so nobody is handed strips for a backup that was never made.
    const setId = await shamirModule.shareSetIdV2(shareSalt);
    const shares: string[] = [];
    for (const part of parts) {
      shares.push(
        await shamirModule.encodeShareV2({ setId, threshold: slots.shamir.threshold, index: part.index, value: part.value })
      );
    }
    return { ...summary, shares };
  } finally {
    for (const part of parts) secureErase(part.value);
    if (!explicit?.shareSecret) secureErase(shareSecret);
    if (!explicit?.masterKey) secureErase(masterKey);
  }
}

/** Byte equality over public values (set ids), so no timing care is needed. */
function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * §4.8's MAY: do these shares belong to a slot that also takes the password?
 * From the slot salts, which are in the clear, so saying so tells the holder
 * nothing anyone holding the container could not compute.
 */
export async function sharesNeedPasswordKeym2(data: Uint8Array, shares: string[]): Promise<boolean> {
  try {
    const { decodeShareAny, shareSetIdV2 } = await loadShamir();
    const core = parseKeym2CoreHeader(data);
    // Bounded like every other reader of this byte: the walk below is over
    // records that exist, not over whatever the count claims.
    const slotCount = Math.min(data[keym2SlotCountOffset(core.version)] as number, KEYM2_MAX_SLOTS);
    const width = keym2SlotLen(core.cipher);
    const table = keym2SlotTableOffset(core.version);
    const ids: Uint8Array[] = [];
    for (const text of shares) {
      // Only the set id is wanted. The value is key material, so it is erased
      // rather than dropped.
      const share = await decodeShareAny(text);
      ids.push(share.setId);
      secureErase(share.value);
    }
    for (let i = 0; i < slotCount; i++) {
      const slot = parseKeym2Slot(data.subarray(table + i * width, table + (i + 1) * width));
      if (slot === null || slot.slotType !== KEYM2_SLOT_TYPE_BOTH) continue;
      const wide = await shareSetIdV2(slot.salt);
      if (ids.some((id) => sameBytes(wide.subarray(0, id.length), id))) return true;
    }
  } catch {
    return false;
  }
  return false;
}

export interface Keym2ShareSet {
  container: Uint8Array;
  /** The share texts, produced once. Nothing can reissue them. */
  shares: string[];
}

/**
 * §4.6. Enrol a k-of-n share set on an existing container, holding one other
 * secret. Returns the new container and the shares.
 *
 * This is the composition the envelope was built for: slot 0 stays the
 * passphrase the owner uses daily, slot 1 becomes shares for whoever inherits
 * it, neither knows the other exists, and **the payload is not re-encrypted**
 * however large it is.
 *
 * The share secret is discarded before this returns. The only way back to it is
 * `k` shares, so the returned strings are the only copy that will ever exist.
 *
 * `explicit` is for conformance harnesses only (§4.5), and is more directly
 * dangerous than a fixed salt: the coefficients are the only thing standing
 * between one share and the secret.
 */
export async function addShamirSlotKeym2(
  container: Uint8Array,
  secrets: Keym2Secrets,
  threshold: number,
  count: number,
  explicit?: { salt?: Uint8Array; shareSecret?: Uint8Array; coefficients?: Uint8Array }
): Promise<Keym2ShareSet> {
  const { shamirSplit, shareSetIdV2, encodeShareV2, SHARE_VALUE_LEN } = await loadShamir();

  const parsed = parseKeym2Container(container);
  if (parsed.records.length >= KEYM2_MAX_SLOTS) {
    throw new KeymakerError("invalid-input", `A container can hold at most ${KEYM2_MAX_SLOTS} slots.`);
  }
  // The salt is chosen before the shares exist, because share_set_id derives
  // from it (§4.6). Two slots cannot share a salt without sharing a set id.
  // Checked before the unwrap, so a refusal never has a master key to clean up.
  const salt = explicit?.salt ?? crypto.getRandomValues(new Uint8Array(SALT_LEN));
  if (salt.length !== SALT_LEN) {
    throw new KeymakerError("invalid-input", "KEYM v2 requires a 32-byte salt.");
  }

  // Ownership (roadmap 9.4, Section 04). This function draws the share secret
  // and, through the split, the coefficients; it unwraps the master key; and it
  // holds each share's value until it is text. Every one of those is erased in
  // the `finally` below, on success and on every failure. What `explicit`
  // supplies is the conformance harness's, reused across calls, and is left
  // untouched.
  const shareSecret = explicit?.shareSecret ?? crypto.getRandomValues(new Uint8Array(SHARE_VALUE_LEN));
  let parts: { index: number; value: Uint8Array }[] = [];
  let master: Uint8Array | null = null;
  try {
    // Split first, as the §4.8 writer does: it validates k and n, and a
    // refused split should cost nothing, not a derivation.
    parts = shamirSplit(shareSecret, threshold, count, explicit?.coefficients);

    master = (await unwrapMasterKey(parsed, secrets)).master;
    // Before the KDF, not after: a refused edit should be the cheap outcome.
    await requireAuthenticSlotTable(parsed, master);

    const prefix = packSlotPrefix({ kdf: KEYM2_KDF_HKDF }, 0, salt, KEYM2_SLOT_TYPE_SHAMIR);
    // Same round-trip through the reader's own validator as the passphrase path.
    if (parseKeym2Slot(concat([prefix, new Uint8Array(MASTER_KEY_LEN + parsed.core.tagOverhead)])) === null) {
      throw new KeymakerError("invalid-input", "KEYM v2 refused to write a slot its own parser rejects.");
    }

    // `finally` for the same reason as the passphrase writer above.
    const slotSecret = buildShamirInput(shareSecret);
    let slotKey: Uint8Array;
    try {
      slotKey = await deriveSlotKey(slotSecret, salt, { kdf: KEYM2_KDF_HKDF });
    } finally {
      secureErase(slotSecret);
    }

    let record: Uint8Array;
    // v3 §5.3. Recomputed here, while `master` is still live: the MAC is the
    // last thing that needs it. Enrolment re-seals the table; it does not
    // touch any other slot or the payload.
    let tableMac: Uint8Array | null = null;
    try {
      record = concat([prefix, await wrapMasterKey(parsed.core.cipher, slotKey, master, concat([parsed.coreBytes, prefix]))]);
      if (keym2HasAuthenticatedTable(parsed.core.version)) {
        tableMac = await computeSlotTableMac(parsed.coreBytes, [...parsed.records, record], master);
      }
    } finally {
      secureErase(slotKey);
    }

    // New share sets are written v2 (KMSHARE2): a 128-bit set id and checksum,
    // and diagnostics a v1 share cannot carry. The container slot is unchanged, so
    // the set id's first four bytes still equal `shareSetId(salt)`, and the unwrap
    // guard compares each share over its own full length against the 16-byte id.
    const setId = await shareSetIdV2(salt);

    const shares: string[] = [];
    for (const part of parts) {
      shares.push(await encodeShareV2({ setId, threshold, index: part.index, value: part.value }));
    }

    const records = [...parsed.records, record];
    return {
      container: concat([
        parsed.coreBytes,
        new Uint8Array([records.length]),
        ...(tableMac ? [tableMac] : []),
        ...records,
        parsed.payload,
      ]),
      shares,

    };
  } finally {
    for (const part of parts) secureErase(part.value);
    secureErase(master);
    if (explicit?.shareSecret === undefined) secureErase(shareSecret);
  }
}

/**
 * §4.7. The slot salts of every passkey slot in a container.
 *
 * Needed before unlocking, and that ordering is the whole shape of a passkey
 * unlock: the PRF salt derives from the slot salt, so a reader has to open the
 * file, find the slot, derive the salt, and only then ask the authenticator
 * anything. A passphrase unlock can ask for the secret first; this cannot.
 *
 * Returns one entry per passkey slot rather than the first, because a container
 * may carry more than one enrolled key and each has its own salt. A caller with
 * one authenticator tries them in turn; §4.7 stores nothing that would let it
 * pick.
 *
 * Structural parse errors propagate. A container this cannot read is not a
 * container with no passkey slots, and saying so by returning an empty array
 * would turn a malformed file into "no passkey enrolled".
 */
export function passkeySlotSaltsKeym2(container: Uint8Array): Uint8Array[] {
  const parsed = parseKeym2Container(container);
  const salts: Uint8Array[] = [];
  for (const record of parsed.records) {
    const slot = parseKeym2Slot(record);
    if (slot !== null && slot.slotType === KEYM2_SLOT_TYPE_PASSKEY) salts.push(slot.salt);
  }
  return salts;
}

/** One slot that carries a share set: its salt, and whether the strips also need the password. */
export interface Keym2ShareSlot {
  salt: Uint8Array;
  /** §4.8: a 0x03 slot opens only for the passphrase and the strips together. */
  needsPassword: boolean;
}

/**
 * §4.6 and §4.8. Every slot that carries a share set, in table order: a Shamir
 * slot (0x02) and a passphrase-and-shares slot (0x03). §4.8 has the strips of
 * the second written exactly as the first's, set id `share_set_id_v2(slot_salt)`
 * and a set code "like any other", so both are share sets to anything that
 * matches a strip to a container.
 *
 * Reads the header and slot table only, never the payload, so the header copy
 * the workbench keeps of a container written straight to a file
 * (`KEYM2_HEADER_PEEK_BYTES`) is enough. Structural errors in what it does read
 * propagate, as above.
 */
export function shareSlotsKeym2(data: Uint8Array): Keym2ShareSlot[] {
  const core = parseKeym2CoreHeader(data);
  const slotCount = data[keym2SlotCountOffset(core.version)] as number;
  if (slotCount < SLOT_COUNT_MIN || slotCount > KEYM2_MAX_SLOTS) reject();
  const width = keym2SlotLen(core.cipher);
  const table = keym2SlotTableOffset(core.version);
  if (data.length < table + slotCount * width) reject();
  const slots: Keym2ShareSlot[] = [];
  for (let i = 0; i < slotCount; i++) {
    const slot = parseKeym2Slot(data.subarray(table + i * width, table + (i + 1) * width));
    if (slot === null) continue;
    if (slot.slotType === KEYM2_SLOT_TYPE_SHAMIR) slots.push({ salt: slot.salt, needsPassword: false });
    else if (slot.slotType === KEYM2_SLOT_TYPE_BOTH) slots.push({ salt: slot.salt, needsPassword: true });
  }
  return slots;
}

/**
 * §4.6 and §4.8. The salt of each share-carrying slot, in table order, for the
 * set code and set id: the paper vault prints the code beside the container,
 * and the printout check compares a scanned strip's set id against these. The
 * same slots as `shareSlotsKeym2`, without the password flag.
 */
export function shamirSlotSaltsKeym2(data: Uint8Array): Uint8Array[] {
  return shareSlotsKeym2(data).map((slot) => slot.salt);
}

/**
 * True when every slot a reader could attempt is a passkey slot.
 *
 * An unparseable record counts as *not* a passkey slot, which is the
 * conservative direction: a slot this build cannot read may be one a newer
 * build can, and refusing to write on the strength of a record we do not
 * understand would block a legitimate container.
 */
function passkeyOnly(records: Uint8Array[]): boolean {
  if (records.length === 0) return false;
  return records.every((r) => {
    const slot = parseKeym2Slot(r);
    return slot !== null && slot.slotType === KEYM2_SLOT_TYPE_PASSKEY;
  });
}

/**
 * §4.7. Enrol a passkey on a container that already opens some other way.
 *
 * There is deliberately no `encryptKeym2(..., prfOutput)` counterpart. A
 * container is created with a passphrase and a passkey is *added*, so the state
 * §4.7 forbids — a container only a piece of hardware opens — is not reachable
 * by following the obvious path. That is the only kind of rule that holds.
 *
 * `prfOutput` is what the authenticator returned for `derivePrfSalt(salt)`, so
 * the caller has to choose the salt, ask the key, and then call this. The salt
 * is therefore a parameter rather than generated here.
 */
export async function addPasskeySlotKeym2(
  container: Uint8Array,
  secrets: Keym2Secrets,
  prfOutput: Uint8Array,
  salt: Uint8Array
): Promise<Uint8Array> {
  if (prfOutput.length !== KEYM2_PRF_OUTPUT_LEN) {
    throw new KeymakerError("invalid-input", "A WebAuthn PRF output is 32 bytes.");
  }
  if (salt.length !== SALT_LEN) {
    throw new KeymakerError("invalid-input", "KEYM v2 requires a 32-byte salt.");
  }

  const parsed = parseKeym2Container(container);
  if (parsed.records.length >= KEYM2_MAX_SLOTS) {
    throw new KeymakerError("invalid-input", `A container can hold at most ${KEYM2_MAX_SLOTS} slots.`);
  }
  const { master } = await unwrapMasterKey(parsed, secrets);
  // Ownership (Section 04): from here the master key is this function's, and
  // every exit erases it. It used to be erased only by a refused table check
  // and by the wrap's own `finally`; a throw between the two, such as a slot
  // key that failed to derive, left it in the heap.
  let record: Uint8Array;
  // v3 §5.3, as in addShamirSlotKeym2: re-seal the table before `master` goes.
  let tableMac: Uint8Array | null = null;
  try {
    // Before the KDF, not after: a refused edit should be the cheap outcome.
    await requireAuthenticSlotTable(parsed, master);

    const prefix = packSlotPrefix({ kdf: KEYM2_KDF_HKDF }, 0, salt, KEYM2_SLOT_TYPE_PASSKEY);
    // Same round-trip through the reader's own validator as the other builders.
    if (parseKeym2Slot(concat([prefix, new Uint8Array(MASTER_KEY_LEN + parsed.core.tagOverhead)])) === null) {
      throw new KeymakerError("invalid-input", "KEYM v2 refused to write a slot its own parser rejects.");
    }

    // `finally` for the same reason as the passphrase writer above.
    const slotSecret = buildPasskeyInput(prfOutput);
    let slotKey: Uint8Array;
    try {
      slotKey = await deriveSlotKey(slotSecret, salt, { kdf: KEYM2_KDF_HKDF });
    } finally {
      secureErase(slotSecret);
    }

    try {
      record = concat([prefix, await wrapMasterKey(parsed.core.cipher, slotKey, master, concat([parsed.coreBytes, prefix]))]);
      if (keym2HasAuthenticatedTable(parsed.core.version)) {
        tableMac = await computeSlotTableMac(parsed.coreBytes, [...parsed.records, record], master);
      }
    } finally {
      secureErase(slotKey);
    }
  } finally {
    secureErase(master);
  }

  const records = [...parsed.records, record];

  // §4.7's one normative rule that is not about bytes. Asked of the result
  // rather than the input, so slot ordering cannot walk around it.
  if (passkeyOnly(records)) {
    throw new KeymakerError(
      "invalid-input",
      "A container cannot have a passkey as its only unlock path: a passkey is hardware, and a container only a lost key opens is lost data."
    );
  }
  return concat([
    parsed.coreBytes,
    new Uint8Array([records.length]),
    ...(tableMac ? [tableMac] : []),
    ...records,
    parsed.payload,
  ]);
}


export interface Keym2DecryptResult {
  data: Uint8Array;
  keyFileUsed: boolean;
  core: Keym2CoreHeader;
  /** Which slot opened it. Zero for every container this version writes. */
  slot: Keym2Slot;
  /**
   * v3 §5.2. Whether the slot table authenticates: true, false, or **null for
   * a v2 container**, which has no MAC and about which nothing is claimed.
   *
   * A false here does **not** mean the data is suspect. The payload is
   * independently authenticated and has already verified by the time this is
   * returned; what changed is the container's *recovery options*. §5.2 requires
   * the plaintext to be returned anyway — refusing would convert detectable
   * tampering into a lost backup, which is the more severe outcome.
   *
   * It cannot say *which* slot changed. The MAC covers the table as a whole and
   * the sealed table is not recoverable from the tampered one, so "the slot
   * table has changed since this backup was created" is the whole of what is
   * known.
   */
  slotTableAuthentic: boolean | null;
}


/**
 * Decrypt a KEYM v2 container.
 *
 * Returns the whole plaintext rather than yielding chunks, and that is a
 * deliberate reading of §5.5: "a prefix of verified chunks is not a verified
 * prefix of the file". A container whose chunk 900 fails has already produced
 * 899 genuine chunks, and an implementation that streamed those somewhere has
 * written 899 MB of attacker-chosen truncation. Nothing is returned until the
 * final chunk verifies *and* carries `final_flag`, so a caller cannot treat a
 * partial result as a success by accident.
 *
 * This is `openKeym2Stream` drained into one buffer sized to the plaintext,
 * which is the commit-on-resolve rule `drain` asks of its callers: the buffer
 * is returned only once `drain` resolves, and erased if it rejects.
 */
export async function decryptKeym2(
  container: Uint8Array,
  password: string,
  keyFile: Uint8Array | null,
  shares?: string[],
  prfOutput?: Uint8Array
): Promise<Keym2DecryptResult> {
  const opened = await openKeym2Stream(containerViewSource(container), password, keyFile, shares, prfOutput);
  const data = new Uint8Array(opened.plaintextLength);
  let at = 0;
  try {
    await opened.drain({
      async write(bytes: Uint8Array): Promise<void> {
        if (at + bytes.length > data.length) reject();
        data.set(bytes, at);
        at += bytes.length;
        // Ownership passed here, and this is the only copy that should
        // survive: the chunk the reader handed over is a second one.
        secureErase(bytes);
      },
    });
    if (at !== data.length) reject();
  } catch (error) {
    // A container that authenticates for nine chunks and fails on the tenth
    // has already produced nine chunks of real plaintext, and they are in
    // `data` by now.
    secureErase(data);
    throw error;
  } finally {
    opened.discard();
  }
  return {
    data,
    keyFileUsed: opened.keyFileUsed,
    core: opened.core,
    slot: opened.slot,
    slotTableAuthentic: opened.slotTableAuthentic,
  };
}

/**
 * A container whose slot has opened and whose chunk 0 has verified, ready to
 * hand its plaintext to a sink. See `openKeym2Stream`.
 */
export interface Keym2OpenedStream {
  readonly core: Keym2CoreHeader;
  /** Which slot opened it. */
  readonly slot: Keym2Slot;
  readonly keyFileUsed: boolean;
  /** v3 §5.2, exactly as `Keym2DecryptResult.slotTableAuthentic`: null for v2. */
  readonly slotTableAuthentic: boolean | null;
  /**
   * The number of bytes `drain` hands to the sink if it resolves. For v2 and v3
   * the sum of the chunk sizes; for v4 the `L` of v4 §4.1, read from chunk 0
   * and already held to v4 §4.4 steps 1–4.
   */
  readonly plaintextLength: number;
  /**
   * Open every remaining chunk and hand the plaintext to `sink`, in order, as
   * each chunk verifies. Single use.
   *
   * **§5.5: the caller commits only when this resolves.** Chunks reach the sink
   * as they verify, and a verified chunk is genuine, but a prefix of verified
   * chunks is not a verified prefix of the file: a container cut at a chunk
   * boundary, or one whose chunk 900 fails, has already handed the sink
   * everything before. So the sink writes to a temporary destination, and the
   * caller makes that the result only after this promise resolves — which it
   * does only once the final chunk has opened under `final_flag = 1`, the
   * chunks have consumed the payload exactly, and, for v4, every byte past
   * `8 + L` has been seen to be zero. On a rejection the caller discards what
   * the sink holds.
   *
   * For v4 the sink receives stream bytes [8, 8 + L) and nothing else: never
   * the length prefix, never a padding byte, and nothing at all before v4
   * §4.4 steps 1–4 have passed (they pass in `openKeym2Stream`).
   *
   * Every rejection is §6's generic decryption failure, except a failure of
   * the source or the sink, which reaches the caller as itself. The payload
   * keys are erased when this settles, either way.
   */
  drain(sink: Keym2ByteSink): Promise<void>;
  /**
   * Erase the payload keys and chunk 0's plaintext if `drain` has not taken it.
   * Idempotent, and safe after `drain`. A caller that opens and then decides
   * not to drain must call this.
   */
  discard(): void;
}

/**
 * Open a container read through `source`: every structural §6 check, the
 * chunk layout from the length alone, then the slot walk and chunk 0 — the
 * same steps, in the same order, as `decryptKeym2` has always taken — without
 * reading any chunk after the first.
 *
 * What it reads is the head (the first `KEYM2_HEADER_PEEK_BYTES` at most) and
 * chunk 0. The layout is computed before any KDF runs; every structural
 * rejection is §6's generic one; and chunk 0 decides which slot candidate is
 * the right one, as it does in `decryptKeym2` (see `unwrapCandidates`). For
 * v4, v4 §4.4 steps 1–4 run here, on chunk 0, so a stream whose length prefix
 * is wrong is refused before a single plaintext byte is handed anywhere.
 *
 * The result holds the payload keys and chunk 0's plaintext until `drain` or
 * `discard`. Read `drain`'s §5.5 contract before using it: the caller commits
 * the output only when `drain` resolves.
 *
 * A source that throws reaches the caller as itself — `blobSource`'s typed
 * "could not be read" error stays that, rather than becoming a wrong password.
 */
export async function openKeym2Stream(
  source: Keym2ByteSource,
  password: string,
  keyFile: Uint8Array | null,
  shares?: string[],
  prfOutput?: Uint8Array
): Promise<Keym2OpenedStream> {
  const total = source.length;
  if (!Number.isSafeInteger(total) || total < 0) reject();
  const headBytes = await source.read(0, Math.min(total, KEYM2_HEADER_PEEK_BYTES));
  const parsed = parseKeym2Head(headBytes, total); // every structural §6 check
  const tagOverhead = parsed.core.tagOverhead;
  const { count, lastSize } = chunkGeometry(total - parsed.payloadOffset, tagOverhead); // also before any KDF
  const last = count - 1;
  const sizeOf = (i: number): number => (i === last ? lastSize : KEYM2_CHUNK_SIZE);
  // The plaintext for v2 and v3; v4 §4.4's P′, the whole padded stream.
  const streamLength = last * KEYM2_CHUNK_SIZE + lastSize;
  const padded = keym2IsPadded(parsed.core.version);

  // An heir holds shares and no password, so an empty password must not become
  // a passphrase attempt: it would burn a full Argon2id derivation per slot to
  // reach the same failure, on the one path where the caller is least likely to
  // understand what went wrong.
  // §4.7 joins §4.6 here: someone unlocking with a passkey has no password
  // either, so an empty one must not become a passphrase attempt that burns a
  // full Argon2id derivation per slot on its way to the same failure.
  const hasOtherSecret = (shares !== undefined && shares.length > 0) || prfOutput !== undefined;
  const secrets: Keym2Secrets = {
    password: password === "" && hasOtherSecret ? undefined : password,
    keyFile,
    shares,
    prfOutput,
  };

  // Chunk 0 decides which slot was the right one.
  //
  // A slot that unwraps has produced *a* master key, not necessarily *the*
  // master key — see `unwrapCandidates`. The payload's own authentication is
  // the only thing that can tell the difference, and chunk 0 carries it, so a
  // candidate is confirmed or discarded for the price of one AEAD open. A walk
  // that committed to the first unwrap would reject a container that opens.
  const firstBlobLen = sizeOf(0) + tagOverhead;
  const firstBlob = await source.read(parsed.payloadOffset, firstBlobLen);
  if (firstBlob.length !== firstBlobLen) reject();

  let chosen:
    | { keys: AeadKeys; slot: Keym2Slot; slotTableAuthentic: boolean | null; first: Uint8Array }
    | null = null;
  for await (const candidate of unwrapCandidates(parsed, secrets)) {
    // Verified before the master key is erased, and before any plaintext is
    // returned — but *after* a slot has already opened, which is what makes
    // this exception to §6's generic-error rule leak nothing: an attacker who
    // cannot open the container never reaches it, so there is no oracle.
    //
    // Computed per candidate, and kept only for the one that turns out to be
    // right. A discarded candidate's verdict describes a key that does not
    // open this payload, and reporting it would be reporting on the attacker's
    // spliced slot rather than on the owner's table.
    // The master key is erased whether or not the two derivations below
    // complete: a WebCrypto failure between them used to leave this
    // candidate's key in the heap, un-zeroed, on the way out.
    let slotTableAuthentic: boolean | null;
    let keys: AeadKeys;
    try {
      slotTableAuthentic = await verifySlotTable(parsed, candidate.master);
      keys = await payloadKeys(candidate.master, parsed.core.cipher);
    } finally {
      secureErase(candidate.master);
    }

    const first = await open(parsed.core.cipher, keys, nonceFor(0, last === 0), firstBlob, parsed.coreBytes);
    if (first === null) {
      secureErase(keys.chachaKey);
      continue;
    }
    chosen = { keys, slot: candidate.slot, slotTableAuthentic, first };
    break;
  }
  // Exhausting the table is the only failure, exactly as it was before: §6's
  // generic rejection, with nothing said about how far the walk got.
  if (chosen === null) reject();
  const { slot, slotTableAuthentic } = chosen;
  let keys: AeadKeys | null = chosen.keys;
  // Chunk 0's plaintext, held until `drain` hands it on or `discard` erases it.
  let held: Uint8Array | null = chosen.first;

  // The window of the stream that is plaintext: all of it for v2 and v3, and
  // [8, 8 + L) for v4.
  let emitFrom = 0;
  let emitTo = streamLength;
  if (padded) {
    // v4 §4.4 steps 1–4, from chunk 0 alone and before anything is emitted.
    // Chunk 0 holds the whole prefix whenever step 1 passes: it is the whole
    // stream when there is one chunk, and a full mebibyte when there are more.
    // Step 3 runs on the 64-bit value before it is narrowed to a number, so a
    // prefix no conforming writer emits cannot be led past
    // `Number.MAX_SAFE_INTEGER` into a length that compares as something else.
    try {
      if (streamLength < PAD_PREFIX_LEN) reject();
      const claimed = new DataView(held.buffer, held.byteOffset, held.byteLength).getBigUint64(0, false);
      if (claimed > BigInt(streamLength - PAD_PREFIX_LEN)) reject();
      const length = Number(claimed);
      if (streamLength !== keym2PaddedLen(PAD_PREFIX_LEN + length)) reject();
      emitFrom = PAD_PREFIX_LEN;
      emitTo = PAD_PREFIX_LEN + length;
    } catch (error) {
      secureErase(held);
      secureErase(keys.chachaKey);
      throw error;
    }
  }

  let used = false;
  const discard = (): void => {
    secureErase(held);
    held = null;
    if (keys !== null) secureErase(keys.chachaKey);
    keys = null;
    used = true;
  };

  const drain = async (sink: Keym2ByteSink): Promise<void> => {
    if (used || keys === null) throw new Error("KEYM: this stream has already been drained or discarded.");
    used = true;
    // The chunk being worked on, held here so the `finally` reaches it.
    let plain: Uint8Array | null = null;
    try {
      let offset = parsed.payloadOffset + firstBlobLen;
      for (let i = 0; i < count; i++) {
        if (i === 0) {
          plain = held;
          held = null;
          if (plain === null) reject();
        } else {
          const blobLen = sizeOf(i) + tagOverhead;
          const blob = await source.read(offset, blobLen);
          if (blob.length !== blobLen) reject();
          offset += blobLen;
          const current = keys;
          if (current === null) reject(); // discarded while draining
          // §5.2, normative: the last chunk consumed must carry final_flag = 1.
          //
          // Enforced by construction — there is no flag to read, only a nonce
          // to get right. Chunk `last` is opened with final_flag = 1, so a
          // truncated container (whose surviving last chunk was sealed with 0)
          // fails authentication. That is the case a length check alone cannot
          // catch: truncation exactly on a chunk boundary leaves a perfectly
          // valid payload length.
          plain = await open(parsed.core.cipher, current, nonceFor(i, i === last), blob, parsed.coreBytes);
          if (plain === null) reject();
        }
        const start = i * KEYM2_CHUNK_SIZE;
        const end = start + plain.length;
        // v4 §4.4 step 5, as the bytes arrive: everything past 8 + L is zero.
        // Checked before this chunk's plaintext is handed on. The AEAD has
        // already authenticated these bytes; the check exists so the two
        // implementations agree on every input (v4 §4.5).
        if (end > emitTo) {
          let nonzero = 0;
          for (let j = Math.max(start, emitTo) - start; j < plain.length; j++) nonzero |= plain[j] as number;
          if (nonzero !== 0) reject();
        }
        const from = Math.max(start, emitFrom);
        const to = Math.min(end, emitTo);
        let out: Uint8Array | null = null;
        if (to > from) {
          if (from === start && to === end) {
            out = plain;
            plain = null;
          } else {
            out = plain.slice(from - start, to - start);
          }
        }
        if (plain !== null) {
          secureErase(plain);
          plain = null;
        }
        // Ownership passes to the sink, which is not told whether this is the
        // last chunk: the only success signal is this promise resolving.
        if (out !== null) await sink.write(out);
      }
      if (offset !== total) reject();
    } finally {
      secureErase(plain);
      discard();
    }
  };

  return {
    core: parsed.core,
    slot,
    keyFileUsed: slot.keyFileUsed,
    slotTableAuthentic,
    plaintextLength: emitTo - emitFrom,
    drain,
    discard,
  };
}

// ---------------------------------------------------------------------------
// Armor and detection (§7)
// ---------------------------------------------------------------------------

/**
 * Chunked, because the spread in `btoa(String.fromCharCode(...arr))` exceeds
 * the maximum call stack for buffers over roughly 65 KB. 32 KB is well under
 * any engine's argument limit.
 *
 * Collected into an array and joined once rather than accumulated with `+=`.
 * That is finding **B9**, which was fixed in the v1 text path and would have
 * come straight back here: at the 100 MB ceiling this is ~3,200 fragments, and
 * an engine that flattens the rope on every concatenation turns it into O(n²).
 * Since the product writes v2, this is the only base64 path the text output has
 * left, so it is the one that has to hold the line.
 */
function toBase64Url(bytes: Uint8Array): string {
  const CHUNK = 0x8000;
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += CHUNK) {
    parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK) as unknown as number[]));
  }
  return btoa(parts.join("")).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text: string): Uint8Array {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/** §7 `keym2:<base64url-unpadded>`. */
export function armorKeym2(container: Uint8Array): string {
  const body = toBase64Url(container);
  const lines: string[] = [];
  for (let i = 0; i < body.length; i += KEYM2_ARMOR_COLUMNS) {
    lines.push(body.slice(i, i + KEYM2_ARMOR_COLUMNS));
  }
  return KEYM2_ARMOR_PREFIX + lines.join("\n");
}

/**
 * Armored text with every line break removed.
 *
 * For channels that are not line-oriented and where each byte costs — a QR
 * code, where capacity is a hard cliff at QR_MAX_BYTES and newlines would be
 * ~1.5% of pure overhead. Whitespace is not part of the encoding, so this and
 * `armorKeym2` decode to the same container.
 */
export function armorKeym2Compact(container: Uint8Array): string {
  return KEYM2_ARMOR_PREFIX + toBase64Url(container);
}

/**
 * §7, case-sensitive and matched byte-for-byte.
 *
 * Accepting `KEYM2:` would put back the exact collision this encoding removes:
 * a reader sniffing four bytes would see the binary magic again, which is the
 * bug v1's `KEYM1:` armor had.
 */
export function dearmorKeym2(text: string): Uint8Array {
  const trimmed = stripIgnorable(text);
  if (!trimmed.startsWith(KEYM2_ARMOR_PREFIX)) reject();
  try {
    // §7, "Characters a reader ignores": the same IGNORABLE set at the ends
    // and inside the body, in both implementations. This used ASCII-only
    // inside and `trim()` at the ends, which differs from Python's `strip()`
    // in both directions (U+FEFF, U+0085, U+001C..U+001F); matching the other
    // implementation's accident is not a rule, so the rule is now written down.
    return fromBase64Url(dropIgnorable(trimmed.slice(KEYM2_ARMOR_PREFIX.length)));
  } catch {
    reject();
  }
}

/**
 * Describe a v2 container from its opening bytes, without opening it.
 *
 * The mirror of `inspectKeym` for v1, and it exists so that switching the
 * product to v2 does not silently drop the "· Argon2id · AES-256-GCM" half of
 * the line the decrypt panel has always shown. Returns null rather than
 * throwing for anything it cannot read — this drives a label, not a decision.
 *
 * The KDF reported is **slot 0's**, because the KDF is a property of a slot
 * now, not of the container. That is exact for everything this version writes
 * and stays honest for the rest: the slot count is reported alongside it, so a
 * multi-slot container from Phase 4 says so rather than implying its one
 * visible KDF is the whole story.
 */
/**
 * What a *password* attempt on this container will cost, read from the header
 * alone and before any secret is supplied.
 *
 * ## Why this exists
 *
 * `unwrapMasterKey` walks the slot table and derives a key for every slot a
 * supplied secret could match, stopping at the first that unwraps. With the
 * right password in slot 0 that is one derivation. With the wrong password —
 * or the right one in the last slot — it is all of them, and every one of them
 * happens before anything has been authenticated.
 *
 * §6 bounds each slot and `KEYM2_MAX_SLOTS` bounds the count, so the total is
 * bounded rather than open-ended. It is just bounded high. Measured on a
 * developer laptop, eight passphrase slots at the ceiling cost **41 s** with
 * Argon2id and **315 s** with PBKDF2 — the PBKDF2 case being the worse one,
 * and the one an external review that quoted "~30 s" had not reached.
 *
 * Nothing here refuses such a container. It cannot: the format permits it,
 * `reference/keym2.py` opens it, and a limit low enough to catch the hostile
 * case would also strand a conforming backup that the app itself could have
 * written. Refusing would trade a slow unlock for a lost one. So the app
 * *discloses* instead, and the user decides whether to wait.
 *
 * ## Only passphrase slots are counted, and that is not an approximation
 *
 * §6 pairs slot types with KDFs and `parseKeym2Slot` enforces it before any
 * derivation: a Shamir or passkey slot must declare HKDF, which takes no cost
 * parameters at all. So a hostile container cannot make an heir's share-based
 * or passkey unlock expensive — the only slots with a cost to inflate are the
 * ones a *password* reaches.
 *
 * That is also why a container carrying more than one passphrase slot is
 * already unusual: neither this app nor `keym2.py` can write a second one.
 * `addShamirSlotKeym2` and `addPasskeySlotKeym2` are the only slot-adders in
 * either implementation.
 *
 * ## The unit is declared work, not predicted time
 *
 * `multipleOfNormal` compares the parameters in the header against this
 * build's default (Argon2id, 64 MiB, t=3), treating Argon2id cost as
 * `memory x time_cost` and PBKDF2 as iterations scaled to match.
 *
 * It is deliberately **not** a seconds estimate. Argon2id's running time is
 * not linear through the origin — there is a fixed per-call overhead, which is
 * exactly why `kdf-calibration.ts` fits two points and an intercept — and
 * `parallelism` is not modelled at all. Measured, the linear ratio
 * over-estimates the Argon2id ceiling by about 2.3x. A number presented as
 * seconds and wrong by that much is worse than no number; a multiple, labelled
 * as a multiple, is honest and is what the decision actually needs.
 *
 * Returns null for anything that is not a readable v2 container, and never
 * throws: it is called on whatever the user pasted.
 */
export interface Keym2UnlockCost {
  /** Slots a password attempt would derive against. */
  passphraseSlots: number;
  /** Slots using HKDF — Shamir and passkey. Free, and listed for context. */
  hkdfSlots: number;
  /** Total declared work over the passphrase slots, as a multiple of one
   *  default unlock. 1 for an ordinary single-slot container. */
  multipleOfNormal: number;
  /**
   * Passphrase slots using Argon2id.
   *
   * Separate from the ratio because it answers a different question. Argon2id
   * runs in hash-wasm, synchronously, so on a page with no Worker it blocks the
   * event loop for the whole derivation — the tab freezes and the Stop button
   * never renders. PBKDF2 goes through WebCrypto, which stays off-thread even
   * in the fallback. A container can therefore be cheap by the ratio and still
   * freeze the tab, or expensive and stay responsive.
   */
  argon2Slots: number;
}

/** One default unlock: Argon2id at 64 MiB, t=3. The denominator of the ratio. */
const NORMAL_ARGON2_UNITS = 64 * 1024 * 3;

/**
 * PBKDF2 iterations worth one default Argon2id unlock.
 *
 * Measured rather than assumed: PBKDF2 at 1,000,000 iterations took 4369 ms
 * against 874 ms for Argon2id at (64 MiB, t=3, p=4) on the same machine, so
 * one default unlock is about 200,000 iterations. Only the order of magnitude
 * matters — this decides whether the UI says "about 3x" or "about 40x", and
 * both readings lead the user to the same decision.
 */
const PBKDF2_ITERS_PER_NORMAL_UNIT = 200_000;

export function keym2UnlockCost(data: Uint8Array): Keym2UnlockCost | null {
  try {
    const core = parseKeym2CoreHeader(data);
    // Version-dependent, not the v2 constant. Reading slot_count from offset 8
    // in a v3 container reads the first byte of container_id — a random value,
    // so a v3 container would be priced from a random slot count or, more
    // often, silently refuse to be priced at all.
    const table = keym2SlotTableOffset(core.version);
    const slotCount = data[keym2SlotCountOffset(core.version)] as number;
    if (slotCount < SLOT_COUNT_MIN || slotCount > KEYM2_MAX_SLOTS) return null;

    const width = keym2SlotLen(core.cipher);
    if (data.length < table + slotCount * width) return null;

    let passphraseSlots = 0;
    let hkdfSlots = 0;
    let argon2Slots = 0;
    let units = 0;
    for (let i = 0; i < slotCount; i++) {
      const at = table + i * width;

      const slot = parseKeym2Slot(data.subarray(at, at + width));
      // §4.4: a slot that will not parse is skipped by the walk, so it costs
      // nothing and must not be counted here either.
      if (slot === null) continue;
      if (slot.kdf.kdf === KEYM2_KDF_HKDF) {
        hkdfSlots++;
        continue;
      }
      passphraseSlots++;
      if (slot.kdf.kdf === KdfId.ARGON2ID) argon2Slots++;
      units +=
        slot.kdf.kdf === KdfId.PBKDF2
          ? slot.kdf.params.iterations / PBKDF2_ITERS_PER_NORMAL_UNIT
          : (slot.kdf.params.memoryKiB * slot.kdf.params.timeCost) / NORMAL_ARGON2_UNITS;
    }

    return {
      passphraseSlots,
      hkdfSlots,
      multipleOfNormal: Math.round(units * 10) / 10,
      argon2Slots,
    };
  } catch {
    return null;
  }
}

/**
 * A sentence for the decrypt panel, or null when there is nothing worth
 * saying.
 *
 * Silent below the threshold on purpose. A notice that appears on every
 * ordinary unlock is one nobody reads by the time it matters, and the
 * container this exists for is not ordinary.
 */
export function describeUnlockCost(cost: Keym2UnlockCost | null): string | null {
  if (cost === null) return null;
  if (cost.multipleOfNormal < UNLOCK_COST_NOTICE_THRESHOLD) return null;
  const slots =
    cost.passphraseSlots > 1
      ? `${cost.passphraseSlots} password slots, each tried in turn,`
      : "settings well above this build's defaults,";
  return (
    `This backup declares ${slots} so unlocking it will take roughly ` +
    `${Math.round(cost.multipleOfNormal)}x as long as usual — and that cost is paid ` +
    `on every attempt, including a wrong password. Nothing is wrong with the file; ` +
    `it is what the container asks for. You can cancel while it runs.`
  );
}

/**
 * Where "slow" starts. 4x a default unlock is comfortably above anything the
 * app writes at its own ceiling for a single slot (Argon2id at 256 MiB t=10 is
 * 13.3 units by this measure, but that is one deliberate choice by the person
 * who made the backup, not a surprise) and well below the multi-slot shapes
 * this is for.
 */
export const UNLOCK_COST_NOTICE_THRESHOLD = 4;

export function inspectKeym2(
  data: Uint8Array
): { kdfLabel: string; cipherLabel: string; slots: number; weakKdf: string | null } | null {
  try {
    const core = parseKeym2CoreHeader(data);
    const table = keym2SlotTableOffset(core.version);
    const slotCount = data[keym2SlotCountOffset(core.version)] as number;
    if (slotCount < SLOT_COUNT_MIN || slotCount > KEYM2_MAX_SLOTS) return null;

    const width = keym2SlotLen(core.cipher);
    if (data.length < table + width) return null;
    const slot = parseKeym2Slot(data.subarray(table, table + width));


    const kdfLabel =
      slot === null
        ? "unrecognised slot"
        : // §4.6 and §4.7 both pair with HKDF, so this has to branch on the slot
          // *type*: on the KDF alone, a passkey slot would be reported as a
          // share set. Neither invents what the container does not carry — no k
          // or n for a share set, and nothing at all naming a credential.
          slot.slotType === KEYM2_SLOT_TYPE_PASSKEY
          ? "passkey / WebAuthn PRF (HKDF-SHA-256)"
          : slot.slotType === KEYM2_SLOT_TYPE_SHAMIR
          ? "Shamir share set (HKDF-SHA-256)"
          : slot.slotType === KEYM2_SLOT_TYPE_BOTH && slot.kdf.kdf !== KEYM2_KDF_HKDF
          ? `password and share set, both needed (${
              slot.kdf.kdf === KdfId.PBKDF2
                ? `PBKDF2 ${slot.kdf.params.iterations.toLocaleString("en-US")} iters`
                : `Argon2id ${Math.round(slot.kdf.params.memoryKiB / 1024)} MiB`
            })`
          : // Unreachable for the three types above, since §6 forbids a
            // passphrase slot from declaring HKDF and the parser enforces it.
            // Kept as the default for a *future* HKDF slot type, which should
            // degrade to a plain label rather than fall through to a branch
            // that reads cost parameters HKDF does not have.
            slot.kdf.kdf === KEYM2_KDF_HKDF
          ? "HKDF-SHA-256"
          : slot.kdf.kdf === KdfId.PBKDF2
            ? `PBKDF2 (${slot.kdf.params.iterations.toLocaleString("en-US")} iters)`
            : `Argon2id (${Math.round(slot.kdf.params.memoryKiB / 1024)} MiB, t=${slot.kdf.params.timeCost}, p=${slot.kdf.params.parallelism})`;
    const cipherLabel =
      core.cipher === CipherId.AES_256_GCM
        ? "AES-256-GCM"
        : core.cipher === CipherId.CHACHA20_POLY1305
          ? "ChaCha20-Poly1305"
          : "AES-256-GCM + ChaCha20-Poly1305";
    // Only a passphrase slot has cost parameters to be weak. A Shamir or
    // passkey slot carries a 32-byte CSPRNG secret through HKDF, where "more
    // iterations" is not a thing that exists — reporting a floor for those
    // would be inventing a concern the construction does not have.
    const weakKdf =
      slot !== null &&
      slot.slotType !== KEYM2_SLOT_TYPE_PASSKEY &&
      slot.slotType !== KEYM2_SLOT_TYPE_SHAMIR &&
      slot.kdf.kdf !== KEYM2_KDF_HKDF
        ? describeWeakKdf(slot.kdf)
        : null;

    return { kdfLabel, cipherLabel, slots: slotCount, weakKdf };
  } catch {
    return null;
  }
}

/**
 * Does this look like a binary container this module handles — v2, v3 or v4?
 *
 * The versions are named rather than compared against `KEYM2_VERSION`. Written
 * that way this asked "is this the version we currently *write*", which is a
 * different question and answered wrongly the moment the default moved: every
 * v2 backup in existence would have stopped being recognised as one, by a
 * module that opens them perfectly well.
 */
export function isKeym2Binary(data: Uint8Array): boolean {
  if (data.length < 5) return false;
  for (let i = 0; i < MAGIC.length; i++) if (data[i] !== MAGIC[i]) return false;
  return isKnownKeym2Version(data[4] as number);
}
