#!/usr/bin/env node
/**
 * The gate on scripts/release-tarball.mjs, the tarball half of step 8 of
 * docs/PQ-RELEASE-SIGNATURE.md section 11.4.
 *
 * The reader has to refuse an archive it cannot classify, so most of this file
 * is refusals, and each one asserts the error class and a fragment of the
 * message that names the reason. Without the fragment, one refusal can mask
 * another: a tarball that is refused for a bad checksum would also "pass" a
 * test meant for a symbolic link.
 *
 * Every refused archive is made from the same good release with one change, so
 * the reason it is refused is the change. The good release is shown to be
 * accepted first, and so is one made by the real GNU tar with the exact flags
 * release.yml uses (skipped, with a line saying so, where that tar is not
 * available).
 *
 * The signature half is in scripts/verify-pq-signature-test.mjs, which signs a
 * statement over a genuine manifest and a swapped tarball and requires the
 * verifier to refuse it.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import {
  MAX_DECOMPRESSED_BYTES,
  TarballError,
  checkReleaseTarball,
  gunzipStrict,
  parseManifestStrict,
  readTar,
} from './release-tarball.mjs';
import {
  BUNDLE_BYTES,
  gz,
  makeTar,
  manifestOf,
  packRelease,
  releaseFiles,
  sha256,
  tarDir,
  tarHeader,
  tarMember,
} from './release-tarball-testkit.mjs';

let failures = 0;
let skips = 0;
function check(name, ok, detail) {
  if (ok) {
    console.log(`  ok   ${name}`);
  } else {
    failures++;
    console.log(`  FAIL ${name}${detail ? `\n         ${detail}` : ''}`);
  }
}

const TAG = 'v9.9.9';
const ROOT = `keymaker-${TAG}`;
const FILES = releaseFiles();
const MANIFEST = manifestOf(FILES);

/** Run `fn`, returning what it threw (or null). Anything but a TarballError is a bug in the test. */
function thrownBy(fn) {
  try {
    fn();
    return null;
  } catch (error) {
    return error;
  }
}

/** The binding check of a packed release against `manifest`, with the good defaults. */
const bind = (tarball, extra = {}) =>
  checkReleaseTarball({ tarball, manifest: MANIFEST, tag: TAG, sigstoreBundle: BUNDLE_BYTES, ...extra });

function refuses(name, fn, fragment) {
  const error = thrownBy(fn);
  check(
    name,
    error instanceof TarballError && error.message.includes(fragment),
    `want a TarballError containing ${JSON.stringify(fragment)}, got ${error === null ? 'no error' : `${error.constructor.name}: ${error.message}`}`
  );
}

// ---- Controls: the good release is accepted ----

console.log('Good releases are accepted\n');

const good = packRelease();
check('the good release is accepted and reports its file count', bind(good) === FILES.size, `got ${thrownBy(() => bind(good))}`);
check('it holds a name over 100 bytes, so the GNU long-name path is exercised', [...FILES.keys()].some((n) => `${ROOT}/${n}`.length > 100));
check('accepted with no Sigstore bundle given (the --no-sigstore case)', bind(good, { sigstoreBundle: null }) === FILES.size);
check('accepted without the optional SHA256SUMS.sigstore member', bind(packRelease({ bundle: null })) === FILES.size);
check('accepted without the optional .nojekyll member', bind(packRelease({ nojekyll: null })) === FILES.size);
check('accepted with no directory entries', bind(packRelease({ dirs: false })) === FILES.size);
check('accepted without the 10 KiB record padding', bind(packRelease({ record: false })) === FILES.size);
check(
  'a different SHA256SUMS.sigstore is not compared when no bundle was given',
  bind(packRelease({ bundle: Buffer.from('other') }), { sigstoreBundle: null }) === FILES.size
);

// A member written in POSIX ustar form, with a prefix field, is joined and read.
{
  const withDir = new Map(FILES).set('dir/f.js', Buffer.from('x\n'));
  const member = tarMember('f.js', Buffer.from('x\n'), { magic: 'posix', prefix: `${ROOT}/dir` });
  const tarball = packRelease({ files: withDir, omit: ['dir/f.js'], raw: [member] });
  check('a ustar member whose name is split across prefix and name is read as one path', bind(tarball, { manifest: manifestOf(withDir) }) === withDir.size);
}

// The real thing: GNU tar with the flags of release.yml's Package step.
{
  const gnu = spawnSync('tar', ['--version'], { encoding: 'utf8' });
  const gzip = spawnSync('gzip', ['--version'], { encoding: 'utf8' });
  if (gnu.status === 0 && /GNU tar/.test(gnu.stdout) && gzip.status === 0) {
    const dir = mkdtempSync(join(tmpdir(), 'release-tarball-'));
    try {
      for (const [name, data] of FILES) {
        mkdirSync(join(dir, ROOT, ...name.split('/').slice(0, -1)), { recursive: true });
        writeFileSync(join(dir, ROOT, name), data);
      }
      writeFileSync(join(dir, ROOT, 'SHA256SUMS'), MANIFEST);
      writeFileSync(join(dir, ROOT, 'SHA256SUMS.sigstore'), BUNDLE_BYTES);
      writeFileSync(join(dir, ROOT, '.nojekyll'), '');
      const packed = spawnSync(
        'sh',
        [
          '-c',
          `tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='UTC 1970-01-01' -cf - ${ROOT} | gzip -n -9 > ${ROOT}.tar.gz`,
        ],
        { cwd: dir, encoding: 'utf8' }
      );
      check('GNU tar and gzip packed the release with the flags of release.yml', packed.status === 0, packed.stderr);
      const real = readFileSync(join(dir, `${ROOT}.tar.gz`));
      const error = thrownBy(() => bind(real));
      check('the tarball GNU tar wrote is accepted', error === null, String(error));
      check('and it is not byte-identical to the builder\'s, so the two writers are independent', sha256(real) !== sha256(good));
      // The same archive with one file changed in place must still be refused.
      writeFileSync(join(dir, ROOT, 'index.html'), 'changed\n');
      const repacked = spawnSync(
        'sh',
        ['-c', `tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='UTC 1970-01-01' -cf - ${ROOT} | gzip -n -9 > changed.tar.gz`],
        { cwd: dir, encoding: 'utf8' }
      );
      check('GNU tar packed the changed release', repacked.status === 0, repacked.stderr);
      refuses('and the real tarball with one file changed is refused', () => bind(readFileSync(join(dir, 'changed.tar.gz'))), '1 changed');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  } else {
    skips++;
    console.log('  SKIP the GNU tar round trip (no GNU tar and gzip on this machine)');
  }
}

// ---- The binding: what the manifest allows the tarball to hold ----

console.log('\nThe tarball must hold the files of SHA256SUMS and nothing else\n');

refuses('an extra file that the manifest does not list is refused', () => bind(packRelease({ add: [['evil.js', Buffer.from('steal()\n')]] })), '1 unlisted (first "evil.js")');
refuses(
  'a file in a subdirectory named like the manifest is still unlisted',
  () => bind(packRelease({ add: [['sub/SHA256SUMS', MANIFEST]] })),
  '1 unlisted (first "sub/SHA256SUMS")'
);
refuses(
  'a file the manifest lists but the tarball lacks is refused',
  () => bind(packRelease({ omit: ['_next/static/chunks/main-0123456789abcdef.js'] })),
  '1 missing (first "_next/static/chunks/main-0123456789abcdef.js")'
);
refuses(
  'a listed file whose bytes were changed is refused',
  () => bind(packRelease({ replace: new Map([['index.html', Buffer.from('<script>steal()</script>\n')]]) })),
  '1 changed (first "index.html")'
);
refuses(
  'a SHA256SUMS inside the tarball that differs from the given one is refused, even when the files match it',
  () => {
    const other = new Map(FILES).set('index.html', Buffer.from('other\n'));
    return bind(packRelease({ files: other, manifest: manifestOf(other) }));
  },
  'is not the given SHA256SUMS'
);
refuses(
  'an embedded SHA256SUMS with one trailing byte is refused',
  () => bind(packRelease({ embedded: Buffer.concat([MANIFEST, Buffer.from('\n')]) })),
  'is not the given SHA256SUMS'
);
refuses('a tarball with no SHA256SUMS is refused', () => bind(packRelease({ omit: ['SHA256SUMS'] })), 'holds no SHA256SUMS');
refuses(
  'a SHA256SUMS.sigstore that differs from the given bundle is refused',
  () => bind(packRelease({ bundle: Buffer.from('{"swapped":true}') })),
  'SHA256SUMS.sigstore inside the tarball is not the given Sigstore bundle'
);
refuses('a non-empty .nojekyll is refused', () => bind(packRelease({ nojekyll: Buffer.from('x') })), 'is not empty');
refuses(
  'a tarball with the files of a different tag is refused',
  () => bind(packRelease({ tag: 'v9.9.8' })),
  'is outside the top directory "keymaker-v9.9.9"'
);
refuses(
  'several problems are all counted',
  () =>
    bind(
      packRelease({
        add: [['evil.js', Buffer.from('x')]],
        omit: ['licenses/NOTICE.txt'],
        replace: new Map([['index.html', Buffer.from('x')]]),
      })
    ),
  '1 unlisted (first "evil.js"), 1 missing (first "licenses/NOTICE.txt"), 1 changed (first "index.html")'
);
// A name given twice must not let the second copy overwrite the first in a
// reader that keeps the last, or let the first stand in a reader that keeps
// the first. The copies here are identical, so a reader that only hashes what
// it keeps would pass both.
refuses(
  'a file name that occurs twice is refused even when both copies are the listed bytes',
  () => bind(packRelease({ add: [['index.html', FILES.get('index.html')]] })),
  'the name "index.html" occurs twice'
);
refuses(
  'a file and a directory of the same name are refused',
  () => bind(packRelease({ raw: [tarDir(`${ROOT}/index.html`)] })),
  'occurs twice'
);
refuses(
  'a file that is also the parent of another name is refused',
  () => bind(packRelease({ add: [['index.html/inner', Buffer.from('x')]] })),
  '"index.html" is both a file and the parent of "index.html/inner"'
);
refuses(
  'the top directory given as a file is refused',
  () => bind(packRelease({ dirs: false, raw: [tarMember(ROOT, Buffer.from('x'))] })),
  'is a file where the top directory belongs'
);
refuses(
  'a member outside the top directory is refused',
  () => bind(packRelease({ raw: [tarMember('evil/x.js', Buffer.from('x'))] })),
  'is outside the top directory'
);
refuses(
  'a member of another top directory with the right prefix as text is refused (no prefix match without the slash)',
  () => bind(packRelease({ raw: [tarMember(`${ROOT}-evil/x.js`, Buffer.from('x'))] })),
  'is outside the top directory'
);

// ---- Member types ----

console.log('\nOnly regular files and directories\n');

for (const [name, type, options] of [
  ['a symbolic link', '2', { linkname: 'index.html' }],
  ['a hard link', '1', { linkname: `${ROOT}/index.html` }],
  ['a character device', '3', {}],
  ['a block device', '4', {}],
  ['a FIFO', '6', {}],
  ['a contiguous file', '7', {}],
  ['a pax extended header', 'x', {}],
  ['a pax global header', 'g', {}],
  ['a sparse file', 'S', {}],
  ['a GNU long link name', 'K', {}],
  ['a GNU volume header', 'V', {}],
  ['an unknown type', 'Z', {}],
]) {
  refuses(`${name} is refused`, () => bind(packRelease({ add: [['link', Buffer.alloc(0), { type, ...options }]] })), 'only regular files and directories are accepted');
}
refuses('a member of the old NUL type is refused', () => bind(packRelease({ add: [['old', Buffer.alloc(0), { type: '\0' }]] })), 'only regular files and directories');
refuses('a regular file with a link name is refused', () => bind(packRelease({ add: [['x', Buffer.from('x'), { linkname: 'y' }]] })), 'has a link name');
refuses('a directory with a size is refused', () => bind(packRelease({ raw: [tarMember(`${ROOT}/d/`, Buffer.from('hello'), { type: '5' })] })), 'has a size');
refuses('a regular file named with a trailing slash is refused', () => bind(packRelease({ add: [['d/', Buffer.from('x')]] })), 'ends in a slash');

// ---- Names ----

console.log('\nNames the manifest cannot match are refused\n');

const named = (rawName, data = Buffer.from('x')) => () => bind(packRelease({ raw: [tarMember(rawName, data)] }));
refuses('an absolute name', named('/etc/cron.d/x'), 'is absolute');
refuses('a ".." part', named(`${ROOT}/../x`), 'has a ".." part');
refuses('a "." part', named(`${ROOT}/./x`), 'has a "." part');
refuses('an empty part', named(`${ROOT}//x`), 'has an empty part');
refuses('a backslash', named(`${ROOT}/a\\b`), 'has a backslash');
refuses('a control character (newline)', named(`${ROOT}/a\nb`), 'has a control character');
refuses('a control character (ESC)', named(`${ROOT}/a\x1b[2Kb`), 'has a control character');
refuses('a C1 control character (U+009B)', named(`${ROOT}/a\u009bb`), 'has a control character');
refuses('a name that is not UTF-8', () => bind(packRelease({ raw: [tarMember(Buffer.concat([Buffer.from(`${ROOT}/`), Buffer.from([0xff, 0xfe])]), Buffer.from('x'))] })), 'is not valid UTF-8');
{
  // A name over 100 bytes is read from the long-name header. The header's own
  // field must agree with it, or the member has two names.
  const longName = `${ROOT}/${'d'.repeat(120)}`;
  const longData = Buffer.concat([Buffer.from(longName), Buffer.from([0])]);
  const pad = Buffer.alloc((512 - (longData.length % 512)) % 512);
  const l = Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: longData.length, mode: 0 }), longData, pad]);
  const body = Buffer.from('x');
  const memberFor = (field) => Buffer.concat([tarHeader({ name: field, size: 1 }), body, Buffer.alloc(511)]);
  refuses('a long name that the member header contradicts', () => bind(packRelease({ raw: [l, memberFor(`${ROOT}/other`)] })), 'differs from its long-name header');
  refuses('two long-name headers in a row', () => bind(packRelease({ raw: [l, l, memberFor(longName.slice(0, 99))] })), 'two GNU long-name headers in a row');
  refuses('a long-name header followed by no member', () => bind(packRelease({ rawEnd: [l] })), 'is followed by no member');
  refuses(
    'a long-name header in a POSIX ustar archive',
    () => bind(packRelease({ raw: [Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: longData.length, mode: 0, magic: 'posix' }), longData, pad])] })),
    'outside the GNU format'
  );
  const noNul = Buffer.from(longName);
  refuses(
    'a long name with no terminating NUL',
    () => bind(packRelease({ raw: [Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: noNul.length, mode: 0 }), noNul, Buffer.alloc((512 - (noNul.length % 512)) % 512)])] })),
    'not one NUL-terminated string'
  );
  const inner = Buffer.from(`${ROOT}/a\0b\0`);
  refuses(
    'a long name with a NUL inside it',
    () => bind(packRelease({ raw: [Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: inner.length, mode: 0 }), inner, Buffer.alloc(512 - inner.length)])] })),
    'not one NUL-terminated string'
  );
  refuses(
    'a long-name header of 5000 bytes',
    () => bind(packRelease({ raw: [Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: 5000, mode: 0 }), Buffer.alloc(5120)])] })),
    'a GNU long-name header of 5000 bytes'
  );
}

// ---- The archive framing ----

console.log('\nHeaders, padding and the end of the archive\n');

const tarOf = (options = {}) => packRelease({ ...options, compress: false });
{
  const t = tarOf();
  const flipped = Buffer.from(t);
  flipped[3] ^= 1; // a byte of the first header's name
  refuses('a header whose checksum is wrong', () => bind(gz(flipped)), 'a header checksum is');
  const garbled = Buffer.from(t);
  garbled.fill(0x41, 148, 156);
  refuses('a checksum field that is not octal', () => bind(gz(garbled)), 'checksum field is not an octal number');
  refuses('a header with the wrong magic', () => bind(packRelease({ add: [['x', Buffer.from('x'), { magic: 'notustar' }]] })), 'not ustar or GNU tar');
  refuses('an old V7 header with no magic', () => bind(packRelease({ add: [['x', Buffer.from('x'), { magic: '\0\0\0\0\0\0\0\0' }]] })), 'not ustar or GNU tar');
  refuses(
    'a GNU header that uses its extended fields',
    () => bind(packRelease({ add: [['x', Buffer.from('x'), { tail: Buffer.from([1]) }]] })),
    'uses its extended fields'
  );
  refuses(
    'a ustar header with bytes after its prefix field',
    () => bind(packRelease({ add: [['x', Buffer.from('x'), { magic: 'posix', tail: Buffer.concat([Buffer.alloc(155), Buffer.from([1])]) }]] })),
    'bytes after its prefix field'
  );
  refuses(
    'a base-256 size',
    () => bind(packRelease({ add: [['x', Buffer.from('hello'), { size: Buffer.from([0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]) }]] })),
    'base-256 form'
  );
  refuses('a size that is not octal', () => bind(packRelease({ add: [['x', Buffer.from('hello'), { size: '0000000abcd\0' }]] })), 'size field is not an octal number');
  refuses('a size that runs past the archive', () => bind(packRelease({ add: [['x', Buffer.from('hello'), { size: '77777777777\0' }]] })), 'ends inside a member');
  refuses('non-zero padding after a member', () => bind(packRelease({ add: [['x', Buffer.from('hello'), { dirtyPad: true }]] })), 'padding after a member is not zero');
  refuses('an archive with no end marker', () => bind(packRelease({ blocks: 0 })), 'no end-of-archive marker');
  refuses('an archive ended by one zero block', () => bind(packRelease({ blocks: 1 })), 'single zero block');
  refuses('an archive that stops inside a header', () => bind(gz(t.subarray(0, 512 * 3 + 100))), 'ends inside');
  refuses('bytes after the end marker', () => bind(packRelease({ junk: Buffer.from('trailing') })), 'bytes other than zeros follow the end of the archive');
  refuses('one non-zero byte in the padding after the end marker', () => bind(packRelease({ record: false, junk: Buffer.from([1]) })), 'bytes other than zeros follow');
  refuses(
    'a second archive appended after the first',
    () => bind(gz(Buffer.concat([tarOf(), tarOf({ tag: 'v9.9.8' })]))),
    'bytes other than zeros follow'
  );
  check('zero padding after the end marker is accepted (the 10 KiB record)', bind(packRelease({ record: true })) === FILES.size);
  check('readTar returns files and directories apart', (() => {
    const members = readTar(tarOf());
    return members.some((m) => m.dir && m.path === ROOT) && members.some((m) => !m.dir && m.path === `${ROOT}/index.html`);
  })());
  check('readTar of a bare end marker is empty', readTar(makeTar([])).length === 0);
}

// ---- gzip ----

console.log('\nThe gzip layer\n');

const flip = (buf, at, mask = 0xff) => {
  const copy = Buffer.from(buf);
  copy[at] ^= mask;
  return copy;
};
refuses('text that is not gzip', () => bind(Buffer.from('FAKE TEST TARBALL, two lines of text saying so.\n')), 'no 1f 8b magic');
refuses('a file too short to be gzip', () => bind(Buffer.from([0x1f, 0x8b, 8, 0])), 'too short');
refuses('an empty file', () => bind(Buffer.alloc(0)), 'too short');
refuses('a gzip member followed by one more byte', () => bind(Buffer.concat([good, Buffer.from([0])])), '1 byte(s) follow the gzip member');
refuses('a gzip member followed by text', () => bind(Buffer.concat([good, Buffer.from('trailing garbage')])), 'byte(s) follow the gzip member');
refuses('two gzip members in one file', () => bind(Buffer.concat([good, gz(Buffer.alloc(1024))])), 'byte(s) follow the gzip member');
refuses('a gzip file with its trailer cut off', () => bind(good.subarray(0, good.length - 5)), 'no complete trailer');
refuses('a gzip file cut in the middle of the stream', () => bind(good.subarray(0, 60)), 'does not decompress');
refuses('a gzip file with a wrong CRC-32', () => bind(flip(good, good.length - 8)), 'CRC-32 does not match');
refuses('a gzip file with a wrong size field', () => bind(flip(good, good.length - 1)), 'size field does not match');
refuses('a gzip file with a stored name (FNAME flag)', () => bind(flip(good, 3, 0x08)), 'header flags are 0x8');
refuses('a gzip file with an unknown compression method', () => bind(flip(good, 2, 0x08)), 'not deflate');
refuses(
  'a deflate stream that does not inflate',
  () => bind(Buffer.concat([good.subarray(0, 10), Buffer.alloc(40, 0xff), good.subarray(good.length - 8)])),
  'does not decompress'
);
{
  const big = gz(Buffer.alloc(3 * 1024 * 1024));
  refuses('a stream that inflates past the limit (a compression bomb)', () => gunzipStrict(big, 1024 * 1024), 'decompresses to more than 1048576 bytes');
  check('the same stream is read when the limit allows it', gunzipStrict(big, 4 * 1024 * 1024).length === 3 * 1024 * 1024);
  check('the default limit is 512 MiB', MAX_DECOMPRESSED_BYTES === 512 * 1024 * 1024);
}
refuses('node\'s own gzip header with a name stored (gzip without -n)', () => bind(Buffer.concat([Buffer.from([0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3]), Buffer.from('x.tar\0'), gzipSync(tarOf()).subarray(10)])), 'header flags are 0x8');
refuses('a tarball not given as bytes', () => checkReleaseTarball({ tarball: 'text', manifest: MANIFEST, tag: TAG }), 'not given as bytes');

// ---- The manifest ----

console.log('\nSHA256SUMS is read as strictly\n');

const h = sha256('x');
const entry = (name) => `${h}  ${name}\n`;
for (const [name, text, fragment] of [
  ['an empty manifest', '', 'is empty'],
  ['a manifest with no final line feed', `${h}  a.js`, 'does not end with a line feed'],
  ['a manifest with CRLF line ends', `${h}  a.js\r\n`, 'has a control character'],
  ['an uppercase hash', `${h.toUpperCase()}  a.js\n`, 'line 1 is not'],
  ['a 63-digit hash', `${h.slice(1)}  a.js\n`, 'line 1 is not'],
  ['one space after the hash', `${h} a.js\n`, 'line 1 is not'],
  ['a binary-mode star', `${h} *a.js\n`, 'line 1 is not'],
  ['a blank line', `${entry('a.js')}\n${entry('b.js')}`, 'line 2 is not'],
  ['a name listed twice', entry('a.js') + entry('a.js'), 'lists "a.js" twice'],
  ['a ".." name', entry('../a.js'), 'has a ".." part'],
  ['an absolute name', entry('/a.js'), 'is absolute'],
  ['a backslash name', entry('a\\b.js'), 'has a backslash'],
  ['a directory name', entry('dir/'), 'has an empty part'],
  ['SHA256SUMS listed in itself', entry('index.html') + entry('SHA256SUMS'), 'which is never listed'],
  ['SHA256SUMS.sigstore listed', entry('index.html') + entry('SHA256SUMS.sigstore'), 'which is never listed'],
  ['.nojekyll listed', entry('index.html') + entry('.nojekyll'), 'which is never listed'],
]) {
  refuses(`manifest refused: ${name}`, () => parseManifestStrict(Buffer.from(text)), fragment);
}
refuses('a manifest that is not UTF-8', () => parseManifestStrict(Buffer.concat([Buffer.from(`${h}  a`), Buffer.from([0xff]), Buffer.from('.js\n')])), 'not valid UTF-8');
check('a good manifest parses to its entries', parseManifestStrict(MANIFEST).size === FILES.size);
refuses(
  'a bad manifest is refused through the check too, whatever the tarball holds',
  () => checkReleaseTarball({ tarball: good, manifest: Buffer.from(`${h}  index.html`), tag: TAG }),
  'does not end with a line feed'
);

console.log('');
if (skips) console.log(`${skips} check(s) SKIPPED.`);
if (failures) {
  console.log(`${failures} check(s) failed.`);
  process.exit(1);
}
console.log("All release tarball checks passed.");
