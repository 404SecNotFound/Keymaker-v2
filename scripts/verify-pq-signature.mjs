#!/usr/bin/env node
/**
 * Verify an SLH-DSA-SHA2-256s signature over a release's SHA256SUMS.
 *
 * This is the cross-check verifier from docs/PQ-RELEASE-SIGNATURE.md, section
 * 5.2. The primary verifier is OpenSSL, which is not this project's code. This
 * one uses `@noble/post-quantum`, a second, independent implementation, so the
 * two can be required to agree on accept *and* on reject. Two implementations
 * that both accept the good case but disagree about a bad one is a real defect,
 * the same reasoning as the Python and TypeScript parity gate.
 *
 * What is checked, and why each is strict:
 *
 *  1. **The public key is exactly an SLH-DSA-SHA2-256s SubjectPublicKeyInfo.**
 *     RFC 9909 section 5: `SEQUENCE { SEQUENCE { OID }, BIT STRING }`, OID
 *     2.16.840.1.101.3.4.3.24, parameters absent, no unused bits, a 64-byte key
 *     (PK.seed || PK.root), and nothing after it. Any other parameter set is
 *     refused by name, not quietly verified under the wrong algorithm. A key
 *     file is the trust anchor, so a key that is "nearly" right is an error in
 *     the input, not a signature that failed.
 *  2. **The signature is 29,792 bytes**, the FIPS 205 size for this parameter
 *     set. A 128s signature (7,856 bytes) is named as such.
 *  3. **The signature verifies in pure mode with an empty context.** No
 *     pre-hash. The manifest bytes are signed as they are.
 *
 * The fingerprint printed on success is the SHA-256 of the DER
 * SubjectPublicKeyInfo, the value docs/PQ-RELEASE-SIGNATURE.md section 4.2
 * makes the anchor. Compare it with the published one; a valid signature from
 * a key you did not expect proves nothing.
 *
 * Exit status: 0 valid, 1 the signature does not verify, 2 usage or malformed
 * input (an unreadable file, a key that is not exactly the expected form).
 *
 * Usage:
 *   node scripts/verify-pq-signature.mjs <manifest> <signature> <pubkey.pem>
 */
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ALGORITHM = 'SLH-DSA-SHA2-256s';
export const PUBLIC_KEY_BYTES = 64;
export const SIGNATURE_BYTES = 29792;

// sigAlgs, { nistAlgorithms 3 } = 2.16.840.1.101.3.4.3, as DER OID content
// bytes. The SLH-DSA arcs under it are from RFC 9909 section 3 (reproduced
// there from the NIST CSOR). @noble/post-quantum does not carry these: it has
// no SubjectPublicKeyInfo support, so the parsing here is ours.
const SIG_ALGS = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
const EXPECTED_ARC = 24;
const SLH_DSA_ARCS = new Map([
  [20, 'SLH-DSA-SHA2-128s'],
  [21, 'SLH-DSA-SHA2-128f'],
  [22, 'SLH-DSA-SHA2-192s'],
  [23, 'SLH-DSA-SHA2-192f'],
  [24, 'SLH-DSA-SHA2-256s'],
  [25, 'SLH-DSA-SHA2-256f'],
  [26, 'SLH-DSA-SHAKE-128s'],
  [27, 'SLH-DSA-SHAKE-128f'],
  [28, 'SLH-DSA-SHAKE-192s'],
  [29, 'SLH-DSA-SHAKE-192f'],
  [30, 'SLH-DSA-SHAKE-256s'],
  [31, 'SLH-DSA-SHAKE-256f'],
]);

// FIPS 205 Table 2 signature sizes, used only to say what a wrong-sized
// signature probably is.
const SIGNATURE_SIZES = new Map([
  [7856, 'SLH-DSA-128s'],
  [17088, 'SLH-DSA-128f'],
  [16224, 'SLH-DSA-192s'],
  [35664, 'SLH-DSA-192f'],
  [49856, 'SLH-DSA-256f'],
]);

/** The input is not something this verifier can judge. Exit status 2. */
export class MalformedInput extends Error {}

// ---- DER ----

/**
 * Read one DER element at `offset`, which must end at or before `limit`.
 *
 * DER, not BER: definite lengths only, in the shortest form. A key with two
 * valid encodings would have two fingerprints, and the fingerprint is the
 * thing people compare.
 */
function readElement(der, offset, limit, what) {
  if (offset + 2 > limit) throw new MalformedInput(`DER is truncated at the ${what}`);
  const tag = der[offset];
  let length = der[offset + 1];
  let start = offset + 2;
  if (length === 0x80) throw new MalformedInput(`DER uses an indefinite length at the ${what}`);
  if (length > 0x80) {
    const count = length & 0x7f;
    if (count > 2) throw new MalformedInput(`DER length is too long at the ${what}`);
    if (start + count > limit) throw new MalformedInput(`DER is truncated at the ${what}`);
    length = 0;
    for (let i = 0; i < count; i++) length = (length << 8) | der[start + i];
    if (length < 0x80 || (count === 2 && length < 0x100)) {
      throw new MalformedInput(`DER uses a non-minimal length at the ${what}`);
    }
    start += count;
  }
  const end = start + length;
  if (end > limit) throw new MalformedInput(`DER element runs past its container at the ${what}`);
  return { tag, start, end };
}

function expectTag(element, tag, name, what) {
  if (element.tag !== tag) {
    throw new MalformedInput(`expected ${name} at the ${what}, found tag 0x${element.tag.toString(16)}`);
  }
}

/** Dotted form of an OID, for error messages only. */
function oidToString(content) {
  if (content.length === 0) return '(empty)';
  const arcs = [Math.floor(content[0] / 40), content[0] % 40];
  if (content[0] >= 80) arcs.splice(0, 2, 2, content[0] - 80);
  let value = 0;
  for (let i = 1; i < content.length; i++) {
    value = value * 128 + (content[i] & 0x7f);
    if ((content[i] & 0x80) === 0) {
      arcs.push(value);
      value = 0;
    }
  }
  return arcs.join('.');
}

/**
 * Parse a DER SubjectPublicKeyInfo and return the raw 64-byte public key.
 * Throws MalformedInput for anything that is not exactly SLH-DSA-SHA2-256s.
 */
export function parsePublicKeyDer(der) {
  const spki = readElement(der, 0, der.length, 'SubjectPublicKeyInfo');
  expectTag(spki, 0x30, 'SEQUENCE', 'SubjectPublicKeyInfo');
  if (spki.end !== der.length) {
    throw new MalformedInput(`${der.length - spki.end} trailing byte(s) after the SubjectPublicKeyInfo`);
  }

  const algorithm = readElement(der, spki.start, spki.end, 'AlgorithmIdentifier');
  expectTag(algorithm, 0x30, 'SEQUENCE', 'AlgorithmIdentifier');
  const oid = readElement(der, algorithm.start, algorithm.end, 'algorithm OID');
  expectTag(oid, 0x06, 'OBJECT IDENTIFIER', 'algorithm OID');
  if (oid.end !== algorithm.end) {
    throw new MalformedInput('AlgorithmIdentifier has parameters; RFC 9909 requires them to be absent');
  }

  const bits = readElement(der, algorithm.end, spki.end, 'subjectPublicKey');
  expectTag(bits, 0x03, 'BIT STRING', 'subjectPublicKey');
  if (bits.end !== spki.end) {
    throw new MalformedInput(`${spki.end - bits.end} unexpected byte(s) after the key inside the SubjectPublicKeyInfo`);
  }

  const content = der.subarray(oid.start, oid.end);
  const underSigAlgs =
    content.length === SIG_ALGS.length + 1 && SIG_ALGS.every((b, i) => content[i] === b);
  const arc = underSigAlgs ? content[SIG_ALGS.length] : -1;
  if (arc !== EXPECTED_ARC) {
    const named = SLH_DSA_ARCS.get(arc);
    throw new MalformedInput(
      named
        ? `public key is ${named}; this verifier accepts only ${ALGORITHM}`
        : `public key algorithm is OID ${oidToString(content)}, not ${ALGORITHM} (2.16.840.1.101.3.4.3.${EXPECTED_ARC})`
    );
  }

  if (bits.end - bits.start < 1) throw new MalformedInput('subjectPublicKey BIT STRING is empty');
  if (der[bits.start] !== 0) {
    throw new MalformedInput(`subjectPublicKey has ${der[bits.start]} unused bits; it must have none`);
  }
  const publicKey = der.subarray(bits.start + 1, bits.end);
  if (publicKey.length !== PUBLIC_KEY_BYTES) {
    throw new MalformedInput(
      `public key is ${publicKey.length} bytes; an ${ALGORITHM} public key is ${PUBLIC_KEY_BYTES} bytes`
    );
  }
  return publicKey;
}

// ---- PEM ----

/**
 * Parse a PEM file holding exactly one PUBLIC KEY block and nothing else.
 *
 * Stricter than RFC 7468 allows on purpose: no explanatory text around the
 * block, no second block, canonical base64 only. A key file that carries
 * anything extra is a key file someone should look at before trusting.
 */
export function parsePublicKeyPem(text) {
  if (typeof text !== 'string') text = Buffer.from(text).toString('latin1');
  if (/[^\x09\x0a\x0d\x20-\x7e]/.test(text)) {
    throw new MalformedInput('key file is not PEM text (it contains binary bytes); expected a PEM PUBLIC KEY');
  }
  const trimmed = text.trim();
  if (trimmed === '') throw new MalformedInput('key file is empty');
  const begins = trimmed.match(/-----BEGIN [^-]*-----/g) || [];
  if (begins.length === 0) throw new MalformedInput('no PEM BEGIN line; expected -----BEGIN PUBLIC KEY-----');
  if (begins.length > 1) throw new MalformedInput('key file holds more than one PEM block');
  if (begins[0] !== '-----BEGIN PUBLIC KEY-----') {
    throw new MalformedInput(`expected a PEM PUBLIC KEY block, found ${begins[0]}`);
  }
  const lines = trimmed.split(/\r?\n/);
  if (lines[0] !== '-----BEGIN PUBLIC KEY-----') {
    throw new MalformedInput('text before the PEM BEGIN line');
  }
  const endIndex = lines.indexOf('-----END PUBLIC KEY-----');
  if (endIndex === -1) throw new MalformedInput('no matching -----END PUBLIC KEY----- line');
  if (endIndex !== lines.length - 1) throw new MalformedInput('text after the PEM END line');

  const base64 = lines.slice(1, endIndex).join('');
  if (base64 === '') throw new MalformedInput('PEM block has no body');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(base64) || base64.length % 4 !== 0) {
    throw new MalformedInput('PEM body is not valid base64');
  }
  const der = Buffer.from(base64, 'base64');
  // Node's decoder ignores non-zero padding bits, so two different texts can
  // decode to one key. Only the canonical one is accepted.
  if (der.toString('base64') !== base64) throw new MalformedInput('PEM body is non-canonical base64');

  const publicKey = parsePublicKeyDer(der);
  return {
    der,
    publicKey,
    fingerprint: createHash('sha256').update(der).digest('hex'),
  };
}

// ---- Verify ----

/**
 * Verify `signature` over `manifest` under the PEM public key.
 *
 * Returns `{ valid, reason, fingerprint }`. Throws MalformedInput when the key
 * is not exactly an SLH-DSA-SHA2-256s SubjectPublicKeyInfo.
 */
export function verifyPqSignature({ manifest, signature, publicKeyPem }) {
  const key = parsePublicKeyPem(publicKeyPem);
  const result = (valid, reason) => ({ valid, reason, fingerprint: key.fingerprint });

  if (signature.length !== SIGNATURE_BYTES) {
    const guess = SIGNATURE_SIZES.get(signature.length);
    return result(
      false,
      `signature is ${signature.length} bytes; an ${ALGORITHM} signature is ${SIGNATURE_BYTES} bytes` +
        (guess ? ` (${signature.length} is the ${guess} size)` : '')
    );
  }

  let valid;
  try {
    // Pure mode (no pre-hash) with an explicitly empty context, matching what
    // the release signature is made with.
    valid = slh_dsa_sha2_256s.verify(
      new Uint8Array(signature),
      new Uint8Array(manifest),
      new Uint8Array(key.publicKey),
      { context: new Uint8Array(0) }
    );
  } catch (error) {
    return result(false, `verifier refused the input: ${error instanceof Error ? error.message : String(error)}`);
  }
  return valid
    ? result(true, `${ALGORITHM} signature valid`)
    : result(false, `${ALGORITHM} signature does not verify against this manifest and key`);
}

// ---- CLI ----

function main(argv) {
  const exit = (code, line) => {
    (code === 0 ? process.stdout : process.stderr).write(`${line}\n`);
    process.exit(code);
  };
  if (argv.length !== 3 || argv.some((a) => a === '-h' || a === '--help')) {
    exit(2, 'usage: node scripts/verify-pq-signature.mjs <manifest> <signature> <pubkey.pem>');
  }
  const [manifestPath, signaturePath, keyPath] = argv;
  const read = (path) => {
    try {
      return readFileSync(path);
    } catch (error) {
      exit(2, `verify-pq: MALFORMED, cannot read ${path}: ${error.code || error.message}`);
    }
  };
  const manifest = read(manifestPath);
  const signature = read(signaturePath);
  const keyBytes = read(keyPath);

  let outcome;
  try {
    outcome = verifyPqSignature({ manifest, signature, publicKeyPem: keyBytes.toString('latin1') });
  } catch (error) {
    if (error instanceof MalformedInput) exit(2, `verify-pq: MALFORMED, ${keyPath}: ${error.message}`);
    throw error;
  }
  if (!outcome.valid) exit(1, `verify-pq: FAILED, ${outcome.reason}`);
  exit(
    0,
    `verify-pq: OK, ${outcome.reason} for ${manifestPath}; key fingerprint ` +
      `(SHA-256 of DER SubjectPublicKeyInfo) ${outcome.fingerprint}`
  );
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2));
}
