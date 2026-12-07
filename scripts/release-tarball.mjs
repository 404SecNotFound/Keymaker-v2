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
 *  - the other regular files are exactly the files the manifest lists, each
 *    with its listed SHA-256: none unlisted, none missing, none changed;
 *  - only SHA256SUMS.sigstore (at most MAX_BUNDLE_BYTES, and identical to the
 *    given bundle when one was given) and an empty .nojekyll may be packed
 *    without being listed, because release.yml packs `out/` after it signs;
 *  - a directory is allowed only above a regular file, so unpacking cannot
 *    create anything the manifest does not describe, and no two names collide
 *    once case and Unicode form are ignored, so unpacking cannot put one
 *    member on another on a case-insensitive or normalising file system;
 *  - at most MAX_MEMBERS members and MAX_NAME_BYTES bytes of names, in the
 *    tarball and in the manifest, refused as the members are read;
 *  - the metadata is what release.yml writes (uid, gid, mtime, names), and the
 *    mode cannot carry a set-ID, sticky, group-write or other-write bit.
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

/**
 * How many members a tarball, and how many names a manifest, may hold, and how
 * many bytes all the names together may total. The reader keeps every name and
 * one tree node per path part in memory, so without these a small hostile
 * archive (a compressed tarball of a couple of MB can carry ninety thousand
 * 4 KiB names) runs the process out of heap after minutes instead of failing.
 * A real release is dozens of short names; these are orders of magnitude above
 * that and still bound the memory to a few hundred MB.
 */
export const MAX_MEMBERS = 20_000;
export const MAX_NAME_BYTES = 1024 * 1024;
/** The limits in force. Only a test passes others, to build an archive that would otherwise be refused first. */
const DEFAULT_LIMITS = Object.freeze({ maxMembers: MAX_MEMBERS, maxNameBytes: MAX_NAME_BYTES });

/** Largest SHA256SUMS.sigstore that may be packed. A real bundle is a few KiB. */
export const MAX_BUNDLE_BYTES = 64 * 1024;

/** Names packed beside the manifest's files without being listed in it. */
export const MANIFEST_NAME = 'SHA256SUMS';
export const BUNDLE_NAME = 'SHA256SUMS.sigstore';
export const DEPLOY_CONTROL_NAME = '.nojekyll';
const PACKED_UNLISTED = new Set([MANIFEST_NAME, BUNDLE_NAME, DEPLOY_CONTROL_NAME]);
/**
 * Names the manifest never lists: the same four scripts/build-manifest.mjs
 * leaves out. The last is not a name the tarball may hold, since nothing
 * writes it today and a release that packed it would carry an unlisted file.
 */
export const NEVER_LISTED = new Set([...PACKED_UNLISTED, 'SHA256SUMS.sigstore.json']);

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
const WINDOWS_DEVICE = /^(?:con|prn|aux|nul|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3])$/i;

function checkPath(path, what) {
  if (path === '') throw new TarballError(`${what} is empty`);
  if (path.startsWith('/')) throw new TarballError(`${what} ${quote(path)} is absolute`);
  if (path.includes('\\')) throw new TarballError(`${what} ${quote(path)} has a backslash`);
  if (/[\x00-\x1f\x7f-\x9f]/.test(path)) throw new TarballError(`${what} ${quote(path)} has a control character`);
  // Already NFC, not repaired: a name that changes under normalisation is two
  // names to two file systems.
  if (path.normalize('NFC') !== path) throw new TarballError(`${what} ${quote(path)} is not in Unicode normalisation form C`);
  for (const part of path.split('/')) {
    if (part === '') throw new TarballError(`${what} ${quote(path)} has an empty part`);
    if (part === '.' || part === '..') throw new TarballError(`${what} ${quote(path)} has a "${part}" part`);
    // Zero-width and bidirectional marks (Cf) and line and paragraph
    // separators make a name read as something it is not.
    if (/[\p{Cf}\p{Zl}\p{Zp}]/u.test(part)) throw new TarballError(`${what} ${quote(path)} has a format or separator character`);
    // Characters Windows reserves, one of which (:) names an alternate data stream.
    if (/[:<>"|?*]/.test(part)) throw new TarballError(`${what} ${quote(path)} has a character Windows reserves`);
    // Windows drops a trailing dot or space, so "index.html." is index.html there.
    if (part.endsWith('.') || part.endsWith(' ')) throw new TarballError(`${what} ${quote(path)} has a part ending in a dot or a space`);
    if (WINDOWS_DEVICE.test(part.split('.')[0].replace(/ +$/, ''))) {
      throw new TarballError(`${what} ${quote(path)} has a part that is a Windows device name`);
    }
  }
  return path;
}

/**
 * What a part is compared as when asking whether two names collide: NFKC
 * normalised and case folded (upper then lower, so that "ss" and the German
 * sharp s are one). The stricter of the usual readings.
 */
const foldPart = (part) => part.normalize('NFKC').toUpperCase().toLowerCase().normalize('NFKC');

/**
 * The names of a tree of files and directories, checked as they are added.
 *
 * One node per path part, found by its folded form, so two names that differ
 * only by case or Unicode form land on the same node and are refused. The work
 * is linear in the bytes of the names: a deep path is walked once, and nothing
 * is rebuilt per ancestor.
 */
class NameTree {
  constructor() {
    this.root = { name: '', path: '', children: new Map(), kind: null, hasFile: false };
    this.directories = [];
  }

  /** Add `path` ('' is the top) as a 'file' or a 'dir'. Throws TarballError. */
  add(path, kind) {
    const parts = path === '' ? [] : path.split('/');
    const chain = [this.root];
    let node = this.root;
    let prefix = '';
    for (const part of parts) {
      if (node.kind === 'file') {
        throw new TarballError(`${quote(node.path)} is both a file and the parent of ${quote(path)}`);
      }
      prefix = prefix === '' ? part : `${prefix}/${part}`;
      const key = foldPart(part);
      let child = node.children.get(key);
      if (child === undefined) {
        child = { name: part, path: prefix, children: new Map(), kind: null, hasFile: false };
        node.children.set(key, child);
      } else if (child.name !== part) {
        throw new TarballError(
          `${quote(child.path)} and ${quote(prefix)} are one name once case and Unicode form are ignored, ` +
            'and would unpack onto one another on some file systems'
        );
      }
      node = child;
      chain.push(node);
    }
    if (node.kind !== null) throw new TarballError(`the name ${quote(path === '' ? '(the top directory)' : path)} occurs twice`);
    if (kind === 'file' && node.children.size > 0) {
      throw new TarballError(`${quote(path)} is both a file and the parent of ${quote([...node.children.values()][0].path)}`);
    }
    node.kind = kind;
    if (kind === 'dir') {
      if (node !== this.root) this.directories.push(node);
    } else {
      for (let i = chain.length - 1; i >= 0 && !chain[i].hasFile; i--) chain[i].hasFile = true;
    }
  }

  /** Every directory must lie above a regular file. */
  finish() {
    for (const dir of this.directories) {
      if (!dir.hasFile) throw new TarballError(`the directory ${quote(dir.path)} lies above no file, so it is not described by SHA256SUMS`);
    }
  }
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
export function parseManifestStrict(manifest, limits = DEFAULT_LIMITS) {
  const text = decodeName(manifest, 'SHA256SUMS');
  if (text === '') throw new TarballError('SHA256SUMS is empty');
  if (!text.endsWith('\n')) throw new TarballError('SHA256SUMS does not end with a line feed');
  const entries = new Map();
  const tree = new NameTree();
  const lines = text.slice(0, -1).split('\n');
  if (lines.length > limits.maxMembers) {
    throw new TarballError(`SHA256SUMS has ${lines.length} lines, more than the ${limits.maxMembers} allowed`);
  }
  let nameBytes = 0;
  for (const [i, line] of lines.entries()) {
    const m = /^([0-9a-f]{64}) {2}([^\n]+)$/.exec(line);
    if (!m) throw new TarballError(`SHA256SUMS line ${i + 1} is not "<64 lowercase hex>  <name>"`);
    nameBytes += Buffer.byteLength(m[2], 'utf8');
    if (nameBytes > limits.maxNameBytes) {
      throw new TarballError(`the names in SHA256SUMS total more than ${limits.maxNameBytes} bytes (at line ${i + 1})`);
    }
    const name = checkPath(m[2], `SHA256SUMS line ${i + 1} name`);
    if (name.endsWith('/')) throw new TarballError(`SHA256SUMS line ${i + 1} names a directory`);
    if (NEVER_LISTED.has(name)) throw new TarballError(`SHA256SUMS lists ${quote(name)}, which is never listed`);
    if (entries.has(name)) throw new TarballError(`SHA256SUMS lists ${quote(name)} twice`);
    try {
      tree.add(name, 'file');
    } catch (error) {
      if (error instanceof TarballError) throw new TarballError(`SHA256SUMS line ${i + 1}: ${error.message}`);
      throw error;
    }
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

/**
 * A numeric field the way GNU tar writes it: `width` - 1 octal digits and a
 * NUL. No spaces, no other terminator, no base-256 form.
 */
function octal(buf, from, width, what) {
  const end = from + width - 1;
  let n = 0;
  for (let i = from; i < end; i++) {
    const c = buf[i];
    if (c < 0x30 || c > 0x37) {
      if (i === from && c & 0x80) throw new TarballError(`the ${what} field uses the base-256 form, which is not accepted`);
      throw new TarballError(`the ${what} field is not ${width - 1} octal digits and a NUL`);
    }
    n = n * 8 + (c - 0x30);
  }
  if (buf[end] !== 0) throw new TarballError(`the ${what} field is not ${width - 1} octal digits and a NUL`);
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
export function readTar(tar, limits = DEFAULT_LIMITS) {
  const members = [];
  let offset = 0;
  let longName = null;
  let nameBytes = 0;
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

    // Checksum: six octal digits, a NUL and a space, and the sum of all 512
    // bytes with the field read as spaces.
    if (header[154] !== 0 || header[155] !== 0x20) throw new TarballError('the checksum field is not 6 octal digits, a NUL and a space');
    const recorded = octal(header.subarray(148, 155), 0, 7, 'checksum');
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
    const size = octal(header, 124, 12, 'size');
    const mode = octal(header, 100, 8, 'mode');
    // What release.yml fixes with --owner=0 --group=0 --numeric-owner
    // --mtime='UTC 1970-01-01', in every header including a long-name one.
    if (octal(header, 108, 8, 'uid') !== 0) throw new TarballError('a header has an owner uid other than 0');
    if (octal(header, 116, 8, 'gid') !== 0) throw new TarballError('a header has an owner gid other than 0');
    if (octal(header, 136, 12, 'mtime') !== 0) throw new TarballError('a header has a modification time other than 0');
    if (!isZero(header, 265, 329)) throw new TarballError('a header carries a user or group name');
    if (!isZero(header, 329, 345)) throw new TarballError('a header carries device numbers');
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

    // Before the name is decoded or kept: a hostile archive is refused as soon
    // as it is over the limit, not after it has been read into memory.
    if (members.length >= limits.maxMembers) throw new TarballError(`the archive holds more than ${limits.maxMembers} members`);
    nameBytes += rawName.length;
    if (nameBytes > limits.maxNameBytes) {
      throw new TarballError(`the member names total more than ${limits.maxNameBytes} bytes (at member ${members.length + 1})`);
    }
    let path = decodeName(rawName, 'a member name');
    if (type === '5') {
      if (size !== 0) throw new TarballError(`directory ${quote(path)} has a size`);
      if (path.endsWith('/')) path = path.slice(0, -1);
    } else if (path.endsWith('/')) {
      throw new TarballError(`file ${quote(path)} has a name that ends in a slash`);
    }
    checkPath(path, 'a member name');
    // The mode is not fixed by the workflow (it follows what `cp -r` gave the
    // files), so it is bound only as far as unpacking can be harmed.
    const shown = mode.toString(8).padStart(4, '0');
    if (mode & ~0o777) throw new TarballError(`${quote(path)} has mode ${shown}, with a set-ID, sticky or other bit above the permission bits`);
    if (mode & 0o022) throw new TarballError(`${quote(path)} has mode ${shown}, which is writable by its group or by others`);
    if (type === '0' && (mode & 0o400) === 0) throw new TarballError(`${quote(path)} has mode ${shown}, which its owner cannot read`);
    if (type === '5' && (mode & 0o500) !== 0o500) throw new TarballError(`${quote(path)} has mode ${shown}, which its owner cannot read and enter`);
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
export function checkReleaseTarball({ tarball, manifest, tag, sigstoreBundle = null, limits = DEFAULT_LIMITS }) {
  const listed = parseManifestStrict(manifest, limits);
  const members = readTar(gunzipStrict(tarball), limits);

  const root = `keymaker-${tag}`;
  const files = new Map();
  const tree = new NameTree();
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
    tree.add(relative, dir ? 'dir' : 'file');
    if (!dir) files.set(relative, data);
  }
  tree.finish();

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
  if (embeddedBundle !== undefined && embeddedBundle.length > MAX_BUNDLE_BYTES) {
    throw new TarballError(`the SHA256SUMS.sigstore inside the tarball is ${embeddedBundle.length} bytes, over the ${MAX_BUNDLE_BYTES} allowed`);
  }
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
    if (PACKED_UNLISTED.has(name)) continue;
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
