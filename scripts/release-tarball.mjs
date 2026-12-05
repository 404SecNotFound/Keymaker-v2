/**
 * Read a release tarball and bind it to its SHA256SUMS.
 *
 * This is the second part of step 8 of docs/PQ-RELEASE-SIGNATURE.md section
 * 11.4, and that section is normative. scripts/verify-pq-signature.mjs calls
 * it after the tarball's own SHA-256 has matched the statement.
 *
 * Why it exists. Step 9 gives the Sigstore verifier the SHA256SUMS file and
 * nothing else, and the SLH-DSA statement can name any tarball. With only the
 * hash comparisons, someone holding just the SLH-DSA key could sign a
 * statement for a genuine SHA256SUMS and a swapped tarball, serve the genuine
 * manifest and bundle beside it, and pass every step. Reading the tarball and
 * requiring it to be the tarball of that manifest closes that gap: the
 * manifest Sigstore vouches for then decides which files the tarball may hold.
 *
 * What is required, in short (the section has the full rules):
 *
 *  - the file is one gzip member, with nothing after it and no decompression
 *    error, and decompresses to at most MAX_DECOMPRESSED_BYTES;
 *  - the result is a ustar or GNU tar of regular files and directories under
 *    `keymaker-<tag>/`, with every header checksum correct and nothing after
 *    the end-of-archive marker but zeros;
 *  - the member SHA256SUMS is byte-identical to the given SHA256SUMS;
 *  - the other files are exactly the files the manifest lists, each with its
 *    listed SHA-256: none unlisted, none missing, none changed;
 *  - only SHA256SUMS.sigstore (identical to the given bundle, when one was
 *    given) and an empty .nojekyll may be packed without being listed, because
 *    release.yml packs `out/` after it signs.
 *
 * It fails closed. A link, a device node, a pax header, a name that repeats,
 * a path form the manifest cannot match, a sparse or base-256 header, trailing
 * bytes or a stream that does not inflate cleanly is a TarballError, not a
 * skipped member. Nothing is written to disk and nothing is extracted: the
 * archive is read from memory, so a hostile name can never become a path.
 */
import { createHash } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';

/** Decompressed size above which a tarball is refused (512 MiB). */
export const MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024;

/** Longest GNU long name accepted. The path limit on common systems. */
const MAX_LONG_NAME = 4096;

/** Names packed beside the manifest's files without being listed in it. */
export const MANIFEST_NAME = 'SHA256SUMS';
export const BUNDLE_NAME = 'SHA256SUMS.sigstore';
export const DEPLOY_CONTROL_NAME = '.nojekyll';
const NEVER_LISTED = new Set([MANIFEST_NAME, BUNDLE_NAME, DEPLOY_CONTROL_NAME]);

/** The tarball is not the tarball of the manifest, or cannot be read strictly. */
export class TarballError extends Error {}

const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** A name or excerpt made safe to quote: JSON-quoted, control bytes escaped, cut short. */
function quote(text) {
  const s = String(text);
  return JSON.stringify(s.length > 60 ? `${s.slice(0, 57)}...` : s);
}

// ---- gzip ----

let crcTable = null;
function crc32(bytes) {
  if (crcTable === null) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = crcTable[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Inflate a file that must be exactly one gzip member.
 *
 * The header is the ten bytes `gzip -n` writes, flags zero (no name, comment,
 * extra field or header CRC). The deflate stream must end exactly where the
 * eight-byte trailer begins, the trailer must match, and nothing may follow.
 * Node's own gunzip would accept trailing bytes and further members silently,
 * which is why the framing is checked here.
 */
export function gunzipStrict(bytes, maxBytes = MAX_DECOMPRESSED_BYTES) {
  if (!(bytes instanceof Uint8Array)) throw new TarballError('the tarball is not given as bytes');
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (buf.length < 10 + 2 + 8) throw new TarballError(`the tarball is ${buf.length} bytes, too short to be a gzip file`);
  if (buf[0] !== 0x1f || buf[1] !== 0x8b) throw new TarballError('the tarball is not a gzip file (no 1f 8b magic)');
  if (buf[2] !== 8) throw new TarballError(`the gzip compression method is ${buf[2]}, not deflate (8)`);
  if (buf[3] !== 0) {
    throw new TarballError(
      `the gzip header flags are 0x${buf[3].toString(16)}; only a plain header (flags 0, as gzip -n writes) is accepted`
    );
  }
  let inflated;
  try {
    inflated = inflateRawSync(buf.subarray(10), { info: true, maxOutputLength: maxBytes });
  } catch (error) {
    if (error && error.code === 'ERR_BUFFER_TOO_LARGE') {
      throw new TarballError(`the tarball decompresses to more than ${maxBytes} bytes`);
    }
    throw new TarballError(`the tarball does not decompress: ${(error && (error.code || error.message)) || 'unknown error'}`);
  }
  const data = inflated.buffer;
  const used = inflated.engine.bytesWritten;
  const trailerAt = 10 + used;
  if (!Number.isSafeInteger(used) || trailerAt + 8 > buf.length) {
    throw new TarballError('the gzip stream has no complete trailer');
  }
  if (trailerAt + 8 !== buf.length) {
    throw new TarballError(`${buf.length - trailerAt - 8} byte(s) follow the gzip member`);
  }
  if (buf.readUInt32LE(trailerAt) !== crc32(data)) throw new TarballError('the gzip CRC-32 does not match the decompressed bytes');
  if (buf.readUInt32LE(trailerAt + 4) !== data.length % 2 ** 32) {
    throw new TarballError('the gzip size field does not match the decompressed bytes');
  }
  return data;
}

// ---- paths ----

/**
 * Validate a path (already decoded) and return it, or throw.
 * `what` names the place in messages. A directory may end in one slash, which
 * the caller strips first.
 */
function checkPath(path, what) {
  if (path === '') throw new TarballError(`${what} is empty`);
  if (path.startsWith('/')) throw new TarballError(`${what} ${quote(path)} is absolute`);
  if (path.includes('\\')) throw new TarballError(`${what} ${quote(path)} has a backslash`);
  if (/[\x00-\x1f\x7f-\x9f]/.test(path)) throw new TarballError(`${what} ${quote(path)} has a control character`);
  for (const part of path.split('/')) {
    if (part === '') throw new TarballError(`${what} ${quote(path)} has an empty part`);
    if (part === '.' || part === '..') throw new TarballError(`${what} ${quote(path)} has a "${part}" part`);
  }
  return path;
}

function decodeName(raw, what) {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw);
  } catch {
    throw new TarballError(`${what} is not valid UTF-8`);
  }
}

// ---- the manifest ----

/** Parse SHA256SUMS as strictly as sha256sum's output form allows. Returns Map name -> hex. */
export function parseManifestStrict(manifest) {
  const text = decodeName(manifest, 'SHA256SUMS');
  if (text === '') throw new TarballError('SHA256SUMS is empty');
  if (!text.endsWith('\n')) throw new TarballError('SHA256SUMS does not end with a line feed');
  const entries = new Map();
  const lines = text.slice(0, -1).split('\n');
  for (const [i, line] of lines.entries()) {
    const m = /^([0-9a-f]{64}) {2}([^\n]+)$/.exec(line);
    if (!m) throw new TarballError(`SHA256SUMS line ${i + 1} is not "<64 lowercase hex>  <name>"`);
    const name = checkPath(m[2], `SHA256SUMS line ${i + 1} name`);
    if (name.endsWith('/')) throw new TarballError(`SHA256SUMS line ${i + 1} names a directory`);
    if (NEVER_LISTED.has(name)) throw new TarballError(`SHA256SUMS lists ${quote(name)}, which is never listed`);
    if (entries.has(name)) throw new TarballError(`SHA256SUMS lists ${quote(name)} twice`);
    entries.set(name, m[1]);
  }
  return entries;
}

// ---- tar ----

const BLOCK = 512;

const isZero = (buf, from, to) => {
  for (let i = from; i < to; i++) if (buf[i] !== 0) return false;
  return true;
};

/** An octal field: optional leading spaces, digits, then NULs or spaces. */
function octal(buf, from, to, what) {
  let end = to;
  while (end > from && (buf[end - 1] === 0 || buf[end - 1] === 0x20)) end--;
  let start = from;
  while (start < end && buf[start] === 0x20) start++;
  const digits = buf.toString('latin1', start, end);
  if (!/^[0-7]+$/.test(digits)) {
    if (buf[from] & 0x80) throw new TarballError(`the ${what} field uses the base-256 form, which is not accepted`);
    throw new TarballError(`the ${what} field is not an octal number`);
  }
  const n = parseInt(digits, 8);
  if (!Number.isSafeInteger(n)) throw new TarballError(`the ${what} field is too large`);
  return n;
}

/** A NUL-terminated text field, with only zero bytes after the terminator. */
function cString(buf, from, to, what) {
  let end = from;
  while (end < to && buf[end] !== 0) end++;
  if (end < to && !isZero(buf, end, to)) throw new TarballError(`the ${what} field has bytes after its terminator`);
  return buf.subarray(from, end);
}

/**
 * Read a tar archive into its members, or throw.
 *
 * Returns `[{ path, dir, data }]` where `path` is the member's full name
 * (without a directory's trailing slash) and `data` is the file's bytes.
 */
export function readTar(tar) {
  const members = [];
  let offset = 0;
  let longName = null;
  for (;;) {
    if (offset + BLOCK > tar.length) throw new TarballError('the archive ends inside a header, with no end-of-archive marker');
    const header = tar.subarray(offset, offset + BLOCK);
    if (isZero(header, 0, BLOCK)) {
      if (offset + 2 * BLOCK > tar.length || !isZero(tar, offset + BLOCK, offset + 2 * BLOCK)) {
        throw new TarballError('the archive has a single zero block, not the two that end it');
      }
      if (!isZero(tar, offset + 2 * BLOCK, tar.length)) throw new TarballError('bytes other than zeros follow the end of the archive');
      if (longName !== null) throw new TarballError('a GNU long-name header is followed by no member');
      return members;
    }

    // Checksum: the sum of all 512 bytes with the checksum field read as spaces.
    const recorded = octal(header, 148, 156, 'checksum');
    let sum = 0;
    for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : header[i];
    if (sum !== recorded) throw new TarballError(`a header checksum is ${recorded}, the bytes sum to ${sum}`);

    const magic = header.toString('latin1', 257, 265);
    let prefix = Buffer.alloc(0);
    if (magic === 'ustar\x0000') {
      if (!isZero(header, 500, BLOCK)) throw new TarballError('a ustar header has bytes after its prefix field');
      prefix = cString(header, 345, 500, 'prefix');
    } else if (magic === 'ustar  \x00') {
      // GNU format. Its atime, ctime, sparse and long-name fields sit where
      // ustar has the prefix; tar writes them zero for a plain file.
      if (!isZero(header, 345, BLOCK)) throw new TarballError('a GNU header uses its extended fields (sparse, atime or ctime)');
    } else {
      throw new TarballError(`a header carries the magic ${quote(magic)}, not ustar or GNU tar`);
    }

    const type = String.fromCharCode(header[156]);
    const size = octal(header, 124, 136, 'size');
    const nameField = cString(header, 0, 100, 'name');
    offset += BLOCK;

    const dataBlocks = Math.ceil(size / BLOCK) * BLOCK;
    if (offset + dataBlocks > tar.length) throw new TarballError('the archive ends inside a member');
    const data = tar.subarray(offset, offset + size);
    if (!isZero(tar, offset + size, offset + dataBlocks)) throw new TarballError('the padding after a member is not zero');
    offset += dataBlocks;

    if (type === 'L') {
      if (magic !== 'ustar  \x00') throw new TarballError('a long-name header outside the GNU format');
      if (longName !== null) throw new TarballError('two GNU long-name headers in a row');
      if (size < 2 || size > MAX_LONG_NAME) throw new TarballError(`a GNU long-name header of ${size} bytes`);
      if (data[size - 1] !== 0 || data.subarray(0, size - 1).includes(0)) {
        throw new TarballError('a GNU long name is not one NUL-terminated string');
      }
      longName = Buffer.from(data.subarray(0, size - 1));
      continue;
    }
    if (type !== '0' && type !== '5') {
      const shown = /[\x21-\x7e]/.test(type) ? type : `0x${header[156].toString(16)}`;
      throw new TarballError(`a member has type ${quote(shown)}; only regular files and directories are accepted`);
    }
    if (!isZero(header, 157, 257)) throw new TarballError('a member has a link name');

    let rawName;
    if (longName !== null) {
      rawName = longName;
      longName = null;
      // GNU tar leaves the first bytes of the long name in the header's own
      // field. A different one would be two names for one member.
      if (!rawName.subarray(0, nameField.length).equals(nameField)) {
        throw new TarballError('a member has a name that differs from its long-name header');
      }
    } else if (prefix.length > 0) {
      rawName = Buffer.concat([prefix, Buffer.from('/'), nameField]);
    } else {
      rawName = nameField;
    }

    let path = decodeName(rawName, 'a member name');
    if (type === '5') {
      if (size !== 0) throw new TarballError(`directory ${quote(path)} has a size`);
      if (path.endsWith('/')) path = path.slice(0, -1);
    } else if (path.endsWith('/')) {
      throw new TarballError(`file ${quote(path)} has a name that ends in a slash`);
    }
    checkPath(path, 'a member name');
    members.push({ path, dir: type === '5', data });
  }
}

// ---- the binding ----

/**
 * Require the tarball to be the tarball of `manifest`, or throw TarballError.
 *
 * `manifest` is the given SHA256SUMS (the file Sigstore vouches for),
 * `sigstoreBundle` the given SHA256SUMS.sigstore bytes or null, and `tag` the
 * release tag, which names the one top directory. Returns the number of
 * manifest files checked.
 */
export function checkReleaseTarball({ tarball, manifest, tag, sigstoreBundle = null }) {
  const listed = parseManifestStrict(manifest);
  const members = readTar(gunzipStrict(tarball));

  const root = `keymaker-${tag}`;
  const files = new Map();
  const seen = new Set();
  for (const { path, dir, data } of members) {
    let relative;
    if (path === root) {
      if (!dir) throw new TarballError(`${quote(path)} is a file where the top directory belongs`);
      relative = '';
    } else if (path.startsWith(`${root}/`)) {
      relative = path.slice(root.length + 1);
    } else {
      throw new TarballError(`member ${quote(path)} is outside the top directory ${quote(root)}`);
    }
    if (seen.has(relative)) throw new TarballError(`the name ${quote(relative === '' ? root : relative)} occurs twice`);
    seen.add(relative);
    if (!dir) files.set(relative, data);
  }
  // A name that is a file and also the parent of another name cannot be
  // extracted, and two readers could disagree about which one wins.
  for (const name of seen) {
    const parts = name.split('/');
    for (let i = 1; i < parts.length; i++) {
      const parent = parts.slice(0, i).join('/');
      if (files.has(parent)) throw new TarballError(`${quote(parent)} is both a file and the parent of ${quote(name)}`);
    }
  }

  // The embedded manifest is the one Sigstore vouches for, or this is some
  // other release.
  const embedded = files.get(MANIFEST_NAME);
  if (embedded === undefined) throw new TarballError('the tarball holds no SHA256SUMS');
  if (!Buffer.from(embedded).equals(Buffer.from(manifest))) {
    throw new TarballError(
      `the SHA256SUMS inside the tarball (SHA-256 ${sha256Hex(embedded)}) is not the given SHA256SUMS (SHA-256 ${sha256Hex(manifest)})`
    );
  }
  const embeddedBundle = files.get(BUNDLE_NAME);
  if (sigstoreBundle !== null && embeddedBundle !== undefined && !Buffer.from(embeddedBundle).equals(Buffer.from(sigstoreBundle))) {
    throw new TarballError('the SHA256SUMS.sigstore inside the tarball is not the given Sigstore bundle');
  }
  const embeddedControl = files.get(DEPLOY_CONTROL_NAME);
  if (embeddedControl !== undefined && embeddedControl.length !== 0) {
    throw new TarballError(`${quote(DEPLOY_CONTROL_NAME)} inside the tarball is not empty`);
  }

  const unlisted = [];
  const altered = [];
  for (const [name, data] of files) {
    if (NEVER_LISTED.has(name)) continue;
    const want = listed.get(name);
    if (want === undefined) unlisted.push(name);
    else if (sha256Hex(data) !== want) altered.push(name);
  }
  const missing = [...listed.keys()].filter((name) => !files.has(name));
  const problems = [
    [unlisted, 'unlisted'],
    [missing, 'missing'],
    [altered, 'changed'],
  ].filter(([names]) => names.length > 0);
  if (problems.length > 0) {
    throw new TarballError(
      problems.map(([names, word]) => `${names.length} ${word} (first ${quote(names.sort()[0])})`).join(', ') +
        ` against the ${listed.size} files of SHA256SUMS`
    );
  }
  return listed.size;
}
