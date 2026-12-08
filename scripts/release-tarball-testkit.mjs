/**
 * Builders for the tests of scripts/release-tarball.mjs and of the tarball
 * step of scripts/verify-pq-signature.mjs.
 *
 * Not a test and not part of any release. It writes tar and gzip bytes by
 * hand, so a test can produce each malformed archive on purpose, and it makes
 * a throwaway SLH-DSA key to sign a release statement with. The key lives in
 * the memory of the process that made it and is never written anywhere.
 *
 * The tar writer is deliberately separate from the reader it tests. It writes
 * GNU-format headers the way `tar --sort=name --owner=0 --group=0
 * --numeric-owner` does (magic "ustar  ", a long-name entry for a name over 100
 * bytes), and every field a malformed archive needs to get wrong can be
 * given.
 */
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { buildStatement } from './pq-statement.mjs';

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

// ---- tar ----

const octalField = (value, width) => `${value.toString(8).padStart(width - 1, '0')}\0`;

/** A numeric field: a number written as GNU tar writes it, or bytes written as given. */
function putNumber(h, at, width, value) {
  if (Buffer.isBuffer(value)) value.copy(h, at);
  else h.write(typeof value === 'string' ? value : octalField(value, width), at, 'latin1');
}

/**
 * One 512-byte tar header.
 *
 * `magic` is 'gnu' ("ustar  \0"), 'posix' ("ustar\0" "00") or a raw string.
 * `badChecksum` writes a wrong checksum. `size`, `mode`, `uid`, `gid` and
 * `mtime` may each be a string or a Buffer, written as given, so a test can
 * put base-256 or non-octal bytes there. `uname`, `gname`, `devmajor` and
 * `devminor` are written as text at their offsets, zero by default (what GNU
 * tar writes with --owner=0 --group=0 --numeric-owner).
 */
export function tarHeader({
  name = '',
  type = '0',
  size = 0,
  linkname = '',
  magic = 'gnu',
  prefix = '',
  mode = 0o644,
  uid = 0,
  gid = 0,
  mtime = 0,
  uname = '',
  gname = '',
  devmajor = '',
  devminor = '',
  badChecksum = false,
  tail = null,
} = {}) {
  const h = Buffer.alloc(512);
  const nameBytes = Buffer.isBuffer(name) ? name : Buffer.from(name, 'utf8');
  if (nameBytes.length > 100) throw new Error('tarHeader: name over 100 bytes, use tarMember');
  nameBytes.copy(h, 0);
  putNumber(h, 100, 8, mode);
  putNumber(h, 108, 8, uid);
  putNumber(h, 116, 8, gid);
  putNumber(h, 124, 12, size);
  putNumber(h, 136, 12, mtime);
  h.write('        ', 148, 'latin1');
  h.write(type, 156, 'latin1');
  h.write(linkname, 157, 'latin1');
  h.write(uname, 265, 'latin1');
  h.write(gname, 297, 'latin1');
  h.write(devmajor, 329, 'latin1');
  h.write(devminor, 337, 'latin1');
  h.write(magic === 'gnu' ? 'ustar  \0' : magic === 'posix' ? 'ustar\x0000' : magic, 257, 'latin1');
  if (prefix !== '') h.write(prefix, 345, 'latin1');
  if (tail !== null) tail.copy(h, 345);
  let sum = 0;
  for (const b of h) sum += b;
  if (badChecksum) sum += 1;
  h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'latin1');
  return h;
}

const pad512 = (data) => Buffer.alloc((512 - (data.length % 512)) % 512);

/**
 * One member: a header, the data and the zero padding. A name over 100 bytes
 * gets a GNU long-name entry first, as GNU tar writes it.
 */
export function tarMember(name, data = Buffer.alloc(0), options = {}) {
  const body = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const nameBytes = Buffer.from(name, 'utf8');
  const parts = [];
  let headerName = nameBytes;
  if (nameBytes.length > 100 && options.longName !== false) {
    const longData = Buffer.concat([nameBytes, Buffer.from([0])]);
    parts.push(tarHeader({ name: '././@LongLink', type: 'L', size: longData.length, mode: 0, ...options.longOptions }), longData, pad512(longData));
    headerName = options.headerName === undefined ? nameBytes.subarray(0, 99) : Buffer.from(options.headerName);
  }
  const padding = pad512(body);
  if (options.dirtyPad && padding.length > 0) padding[padding.length - 1] = 1;
  const { dirtyPad, longName, longOptions, headerName: ignoredHeaderName, ...headerOptions } = options;
  parts.push(tarHeader({ ...headerOptions, name: headerName, size: options.size ?? body.length }), body, padding);
  return Buffer.concat(parts);
}

/** A directory member, with the trailing slash tar writes. */
export const tarDir = (name, options = {}) => tarMember(name.endsWith('/') ? name : `${name}/`, Buffer.alloc(0), { type: '5', mode: 0o755, ...options });

/**
 * Parts joined, closed with `blocks` zero blocks (two end an archive) and, for
 * a proper end, padded to GNU tar's 10 KiB record. `junk` is appended last.
 */
export function makeTar(parts, { blocks = 2, record = true, junk = null } = {}) {
  const closed = Buffer.concat([...parts, Buffer.alloc(512 * blocks)]);
  const padded = record && blocks === 2 ? Buffer.concat([closed, Buffer.alloc((10240 - (closed.length % 10240)) % 10240)]) : closed;
  return junk === null ? padded : Buffer.concat([padded, junk]);
}

/** gzip as `gzip -n` writes it: header flags zero, no name. */
export const gz = (bytes) => gzipSync(bytes, { level: 9 });

// ---- a release ----

export const REPOSITORY = '404SecNotFound/Keymaker-v2';

/**
 * The files of a small release, as Map name -> bytes. One path is long enough
 * that its name inside `keymaker-v9.9.9/` needs a GNU long-name entry.
 */
export function releaseFiles() {
  return new Map([
    ['index.html', Buffer.from('<!doctype html><title>Keymaker</title><script src="_next/static/chunks/main-0123456789abcdef.js"></script>\n')],
    ['_next/static/chunks/main-0123456789abcdef.js', Buffer.from('console.log("main");\n')],
    [
      '_next/static/chunks/app/some-very-long-route-segment-name/another-long-segment-name-here/page-0123456789abcdef0123456789abcdef.js',
      Buffer.from('console.log("page");\n'),
    ],
    ['licenses/NOTICE.txt', Buffer.from('notices\n')],
  ]);
}

/** SHA256SUMS in the form scripts/build-manifest.mjs writes: sorted, two spaces, LF. */
export function manifestOf(files) {
  return Buffer.from(
    [...files.keys()]
      .sort()
      .map((name) => `${sha256(files.get(name))}  ${name}\n`)
      .join('')
  );
}

export const BUNDLE_BYTES = Buffer.from('{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","messageSignature":{}}\n');

/**
 * Pack a release the way release.yml does: a top directory `keymaker-<tag>`
 * holding `out/`, which is the site files plus SHA256SUMS,
 * SHA256SUMS.sigstore and an empty .nojekyll.
 *
 * Every option is a way to make it wrong:
 *   embedded   the bytes packed as SHA256SUMS (default: `manifest`)
 *   bundle     the bytes packed as SHA256SUMS.sigstore, or null for none
 *   nojekyll   the bytes packed as .nojekyll, or null for none
 *   omit       names left out of the archive
 *   replace    Map name -> bytes packed instead of the real ones
 *   add        [name, bytes, tarMember options] members packed under the
 *              top directory after the real ones (a repeated name too)
 *   raw        Buffers written right after the top directory entry, as they
 *              are, so a member may sit outside the top directory
 *   rawEnd     Buffers written after every member, before the end marker
 *   blocks     zero blocks that end the archive (default 2)
 *   junk       bytes appended after the end of the archive
 *   dirs       write the directory entries tar writes (default true)
 *   record     pad to a 10 KiB record (default true)
 *   compress   gzip the result (default true)
 */
export function packRelease({
  tag = 'v9.9.9',
  files = releaseFiles(),
  manifest = manifestOf(files),
  embedded = manifest,
  bundle = BUNDLE_BYTES,
  nojekyll = Buffer.alloc(0),
  omit = [],
  replace = new Map(),
  add = [],
  raw = [],
  rawEnd = [],
  blocks = 2,
  junk = null,
  dirs = true,
  record = true,
  compress = true,
} = {}) {
  const root = `keymaker-${tag}`;
  const entries = new Map(files);
  entries.set('SHA256SUMS', embedded);
  if (bundle !== null) entries.set('SHA256SUMS.sigstore', bundle);
  if (nojekyll !== null) entries.set('.nojekyll', nojekyll);
  for (const name of omit) entries.delete(name);
  for (const [name, data] of replace) entries.set(name, data);

  const parts = [];
  if (dirs) parts.push(tarDir(root));
  parts.push(...raw);
  const names = [...entries.keys()].sort();
  const madeDirs = new Set();
  for (const name of names) {
    if (dirs) {
      const segments = name.split('/');
      for (let i = 1; i < segments.length; i++) {
        const dir = segments.slice(0, i).join('/');
        if (!madeDirs.has(dir)) {
          madeDirs.add(dir);
          parts.push(tarDir(`${root}/${dir}`));
        }
      }
    }
    parts.push(tarMember(`${root}/${name}`, entries.get(name)));
  }
  for (const [name, data, options] of add) parts.push(tarMember(`${root}/${name}`, data, options));
  parts.push(...rawEnd);
  const tar = makeTar(parts, { blocks, junk, record });
  return compress ? gz(tar) : tar;
}

// ---- a throwaway signing key ----

const tlv = (tag, content) => {
  const n = content.length;
  const len = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...len]), content]);
};
const SIG_ALGS_OID = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

/** A fresh SLH-DSA-SHA2-256s key with its SubjectPublicKeyInfo, PEM and fingerprint. */
export function makeKey() {
  const { secretKey, publicKey } = slh_dsa_sha2_256s.keygen();
  const der = tlv(
    0x30,
    Buffer.concat([
      tlv(0x30, tlv(0x06, Buffer.from([...SIG_ALGS_OID, 24]))),
      tlv(0x03, Buffer.concat([Buffer.from([0]), Buffer.from(publicKey)])),
    ])
  );
  const pem = `-----BEGIN PUBLIC KEY-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END PUBLIC KEY-----\n`;
  return { secretKey, publicKey, der, pem, fingerprint: sha256(der) };
}

/**
 * A release statement over `manifest` and `tarball`, signed by `key`.
 * The key may be a stolen one: a signature is only as good as the statement
 * it was asked to sign, which is the point of the tests that use this.
 */
export function signRelease({ key, manifest, tarball, tag = 'v9.9.9', commit = '9'.repeat(40) }) {
  const statement = buildStatement({
    repository: REPOSITORY,
    tag,
    commit,
    sha256sumsSha256: sha256(manifest),
    tarballSha256: sha256(tarball),
  });
  const signature = Buffer.from(slh_dsa_sha2_256s.sign(statement, key.secretKey, { context: new Uint8Array(0) }));
  return { statement, signature };
}
