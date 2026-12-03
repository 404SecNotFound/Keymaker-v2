#!/usr/bin/env node
/**
 * The gate on scripts/verify-pq-signature.mjs, the cross-check verifier for
 * the post-quantum release signature (docs/PQ-RELEASE-SIGNATURE.md, sections
 * 5.2 and 7).
 *
 * A signature verifier is only as good as the inputs it has been seen to
 * refuse. Accepting the good vector proves almost nothing: a verifier that
 * returns true passes that check. So most of this file is rejections, and each
 * rejection asserts three things: the exit status, that the output is exactly
 * one line, and a fragment of that line naming the reason. The reason matters
 * because the verifier has layers. Without it, removing one check can be
 * masked by a later one failing for a different reason, and the test would
 * keep passing on a hole.
 *
 * Every vector the rejections depend on is first shown to be genuine. The
 * second key's signature and the 128s signature are verified under their own
 * keys directly with the library, so "rejected under key A" cannot be passing
 * because the vector was garbage to begin with.
 *
 * The CLI is driven as a subprocess, because the exit status is the contract
 * a release workflow will read. The exported function is called once as well,
 * because the workflow may import it rather than spawn it.
 *
 * No network, no OpenSSL. The fixtures are throwaway-key vectors in
 * scripts/fixtures/pq/, hashed against their own SHA256SUMS.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { slh_dsa_sha2_128s, slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { MalformedInput, verifyPqSignature } from './verify-pq-signature.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = join(ROOT, 'scripts', 'verify-pq-signature.mjs');
const FIXTURES = join(ROOT, 'scripts', 'fixtures', 'pq');

let failures = 0;
function check(name, ok, detail) {
  if (ok) {
    console.log(`  ok   ${name}`);
  } else {
    failures++;
    console.log(`  FAIL ${name}${detail ? `\n         ${detail}` : ''}`);
  }
}

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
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

// ---- 3. The vectors the rejections rely on are genuine ----

console.log('\nPositive controls (library called directly)\n');

check('key B signature verifies under key B', slh_dsa_sha2_256s.verify(SIG_B, MANIFEST, B.key));
check('128s signature verifies under the 128s key', slh_dsa_sha2_128s.verify(SIG_128S, MANIFEST, K128.key));
check('key A signature verifies under key A', slh_dsa_sha2_256s.verify(SIG_A, MANIFEST, A.key));

// ---- 4. The CLI ----

const work = mkdtempSync(join(tmpdir(), 'pq-signature-test-'));
let counter = 0;
/** Write bytes to a fresh temp file and return its path. */
function temp(bytes, name = 'input') {
  const path = join(work, `${counter++}-${name}`);
  writeFileSync(path, bytes);
  return path;
}

function runCli(args) {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
  const lines = `${r.stdout}${r.stderr}`.split('\n').filter((l) => l !== '');
  return { status: r.status, lines, stdout: r.stdout, stderr: r.stderr };
}

/** Run the CLI and require an exit status, one output line, and a fragment in it. */
function expectCli(name, args, status, fragment) {
  const r = runCli(args);
  const line = r.lines.join(' | ');
  const stream = status === 0 ? r.stdout : r.stderr;
  check(
    name,
    r.status === status && r.lines.length === 1 && stream.includes(fragment),
    `exit ${r.status} (want ${status}), ${r.lines.length} line(s), want ${JSON.stringify(fragment)}:\n         ${line}`
  );
  return r;
}

const manifestPath = fixture('manifest.txt');
const sigA = fixture('slhdsa-sha2-256s-a.sig');
const keyA = fixture('slhdsa-sha2-256s-a.pub.pem');

try {
  console.log('\nAccepts\n');

  const good = expectCli('accepts the good vector (exit 0)', [manifestPath, sigA, keyA], 0, 'verify-pq: OK');
  // The fingerprint is computed here from the PEM, not taken from the
  // verifier, and it is over the whole DER SubjectPublicKeyInfo.
  check(
    'prints the SHA-256 of the DER SubjectPublicKeyInfo',
    good.stdout.includes(` ${sha256(A.der)}\n`),
    `want ${sha256(A.der)} in: ${good.stdout.trim()}`
  );

  const crlf = temp(PEM_A.toString('utf8').replace(/\n/g, '\r\n'), 'crlf.pem');
  expectCli('accepts the same key with CRLF line endings', [manifestPath, sigA, crlf], 0, 'verify-pq: OK');

  const api = verifyPqSignature({ manifest: MANIFEST, signature: SIG_A, publicKeyPem: PEM_A.toString('utf8') });
  check(
    'exported verifyPqSignature accepts the good vector with the same fingerprint',
    api.valid === true && api.fingerprint === sha256(A.der),
    JSON.stringify(api)
  );
  const apiBad = verifyPqSignature({ manifest: MANIFEST, signature: SIG_B, publicKeyPem: PEM_A.toString('utf8') });
  check('exported verifyPqSignature rejects the wrong key', apiBad.valid === false, JSON.stringify(apiBad));

  // ---- Signature rejections: exit 1 ----

  console.log('\nRejects the signature (exit 1)\n');

  const flipped = Buffer.from(MANIFEST);
  flipped[Math.floor(flipped.length / 2)] ^= 0x01;
  expectCli('rejects a manifest with one byte flipped', [temp(flipped), sigA, keyA], 1, 'does not verify');
  expectCli(
    'rejects a manifest with a newline appended',
    [temp(Buffer.concat([MANIFEST, Buffer.from('\n')])), sigA, keyA],
    1,
    'does not verify'
  );

  expectCli(
    'rejects a signature by a second 256s key (wrong key)',
    [manifestPath, fixture('slhdsa-sha2-256s-b.sig'), keyA],
    1,
    'does not verify'
  );

  const sigFlipped = Buffer.from(SIG_A);
  sigFlipped[1000] ^= 0x80;
  expectCli('rejects a signature with one byte flipped', [manifestPath, temp(sigFlipped), keyA], 1, 'does not verify');

  expectCli(
    'rejects a truncated signature (last byte dropped)',
    [manifestPath, temp(SIG_A.subarray(0, SIG_A.length - 1)), keyA],
    1,
    'signature is 29791 bytes'
  );
  expectCli(
    'rejects a signature with a byte appended',
    [manifestPath, temp(Buffer.concat([SIG_A, Buffer.from([0])])), keyA],
    1,
    'signature is 29793 bytes'
  );
  expectCli('rejects an empty signature', [manifestPath, temp(Buffer.alloc(0)), keyA], 1, 'signature is 0 bytes');

  expectCli(
    'rejects a 128s signature presented under the 256s key',
    [manifestPath, fixture('slhdsa-sha2-128s.sig'), keyA],
    1,
    '7856 is the SLH-DSA-128s size'
  );

  // ---- Key refusals: exit 2 ----

  console.log('\nRefuses the key (exit 2)\n');

  expectCli(
    'refuses a 128s public key',
    [manifestPath, fixture('slhdsa-sha2-128s.sig'), fixture('slhdsa-sha2-128s.pub.pem')],
    2,
    'public key is SLH-DSA-SHA2-128s'
  );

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
    [manifestPath, sigA, temp(rfcExample, 'rfc.pem')],
    2,
    'public key is SLH-DSA-SHA2-128s'
  );

  // DER built from parts, so each mutation changes one thing and keeps every
  // length consistent. The builder is first shown to reproduce key A exactly.
  const tlv = (tag, content) => {
    const n = content.length;
    const len = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
    return Buffer.concat([Buffer.from([tag, ...len]), content]);
  };
  const SIG_ALGS = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
  const spki = ({ oid = Buffer.from([...SIG_ALGS, 24]), params = Buffer.alloc(0), unused = 0, key = A.key, inside = Buffer.alloc(0) } = {}) =>
    tlv(
      0x30,
      Buffer.concat([
        tlv(0x30, Buffer.concat([tlv(0x06, oid), params])),
        tlv(0x03, Buffer.concat([Buffer.from([unused]), key])),
        inside,
      ])
    );
  const pemOf = (der, label = 'PUBLIC KEY') =>
    `-----BEGIN ${label}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
  const derKey = (der, name) => temp(pemOf(der), `${name}.pem`);

  check('the DER builder reproduces key A byte for byte', spki().equals(A.der));

  const refuseDer = (name, der, fragment) => expectCli(name, [manifestPath, sigA, derKey(der, 'k')], 2, fragment);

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
  const refusePem = (name, text, fragment) =>
    expectCli(name, [manifestPath, sigA, temp(text, 'k.pem')], 2, fragment);

  refusePem('refuses an empty key file', '', 'key file is empty');
  refusePem('refuses raw DER in place of PEM', A.der, 'not PEM text');
  refusePem('refuses a file with no PEM block', 'hello\n', 'no PEM BEGIN line');
  refusePem('refuses a PEM block with a different label', pemOf(A.der, 'CERTIFICATE'), 'found -----BEGIN CERTIFICATE-----');
  refusePem('refuses two PUBLIC KEY blocks in one file', pemA + pemA, 'more than one PEM block');
  refusePem('refuses text before the BEGIN line', `comment\n${pemA}`, 'text before the PEM BEGIN line');
  refusePem('refuses text after the END line', `${pemA}trailing\n`, 'text after the PEM END line');
  refusePem('refuses a missing END line', pemA.replace('-----END PUBLIC KEY-----\n', ''), 'no matching -----END PUBLIC KEY-----');
  refusePem('refuses a PEM block with no body', '-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n', 'no body');
  refusePem('refuses a non-base64 character in the body', pemA.replace('MFAw', 'MF*w'), 'not valid base64');
  refusePem('refuses a space inside a base64 line', pemA.replace('MFAw', 'MF Aw'), 'not valid base64');
  // The last quantum of key A is "bw==": 'w' carries four padding bits that
  // must be zero. 'x' sets one, and Node decodes both to the same byte.
  check('key A ends in a quantum with padding bits ("bw==")', pemA.includes('bw==\n'));
  refusePem('refuses non-canonical base64 padding bits', pemA.replace('bw==', 'bx=='), 'non-canonical base64');

  // ---- Usage ----

  console.log('\nUsage (exit 2)\n');

  expectCli('no arguments prints usage', [], 2, 'usage:');
  expectCli('two arguments prints usage', [manifestPath, sigA], 2, 'usage:');
  expectCli('a missing manifest is reported', [join(work, 'does-not-exist'), sigA, keyA], 2, 'cannot read');
  expectCli('a missing key file is reported', [manifestPath, sigA, join(work, 'does-not-exist')], 2, 'cannot read');

  let threw = null;
  try {
    verifyPqSignature({ manifest: MANIFEST, signature: SIG_128S, publicKeyPem: PEM_128S.toString('utf8') });
  } catch (error) {
    threw = error;
  }
  check('exported verifyPqSignature throws MalformedInput for a 128s key', threw instanceof MalformedInput, String(threw));
} finally {
  rmSync(work, { recursive: true, force: true });
}

// ---- 5. The library stays out of the app ----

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
if (failures) {
  console.log(`${failures} check(s) failed.`);
  process.exit(1);
}
console.log('All PQ signature checks passed.');
