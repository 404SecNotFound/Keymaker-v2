#!/usr/bin/env node
/**
 * Verify a release's post-quantum signature: the docs/PQ-RELEASE-SIGNATURE.md
 * section 11.4 verifier.
 *
 * The CLI performs the nine steps of section 11.4 in order and stops at the
 * first that fails:
 *
 *  1. parse the public key strictly and compute its fingerprint;
 *  2. compare that fingerprint with the expected one, which is a required
 *     argument and is never taken from the key file, the release or a default;
 *  3. verify the SLH-DSA signature over the statement bytes;
 *  4. only then parse the statement (scripts/pq-statement.mjs), so no field of
 *     an unsigned statement is ever reported;
 *  5. the statement's tag must be the tag the user expects (the replay check);
 *  6. its repository must be the expected repository;
 *  7. SHA-256 of the given SHA256SUMS must match the statement;
 *  8. SHA-256 of the given tarball must match the statement, and the tarball
 *     must be the tarball of the given SHA256SUMS: the SHA256SUMS packed
 *     inside it is byte-identical to the given one, its regular files are the
 *     files that manifest lists (each with its listed hash, none unlisted,
 *     none missing) and its directories, names and modes cannot unpack into
 *     anything else (scripts/release-tarball.mjs). Without this the Sigstore
 *     half would vouch for a manifest and the SLH-DSA key alone for a tarball,
 *     and one stolen key would be enough;
 *  9. the Sigstore bundle for SHA256SUMS must verify with the identity of
 *     release.yml at the expected tag. The rule is both signatures, not either.
 *     --no-sigstore skips this step for use with no network, and the success
 *     line then says the result is weaker.
 *
 * A missing signature file is a failure (exit 1), not an "unsigned" state.
 *
 * Exit status: 0 every step passed, 1 a check failed, 2 usage error or input
 * the verifier cannot judge (an unreadable file, a key that is not exactly the
 * expected form).
 *
 * Usage:
 *   node scripts/verify-pq-signature.mjs --statement PATH --signature PATH
 *     --key PATH --fingerprint HEX64 --tag vX.Y.Z --manifest PATH
 *     --tarball PATH [--repository OWNER/NAME]
 *     (--sigstore-bundle PATH | --no-sigstore)
 *
 * The rest of this comment describes the low-level signature check the steps
 * above are built on, exported as verifyPqSignature.
 *
 * It began as the cross-check verifier from docs/PQ-RELEASE-SIGNATURE.md,
 * section 5.2. The primary verifier is OpenSSL, which is not this project's code. This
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
 *     pre-hash. The message bytes (the release statement, in the CLI) are
 *     signed as they are.
 *
 * The fingerprint is the SHA-256 of the DER SubjectPublicKeyInfo, the value
 * docs/PQ-RELEASE-SIGNATURE.md section 11.3 makes the anchor. The CLI compares
 * it with the expected fingerprint, which is a required argument. A valid
 * signature from a key you did not expect proves nothing.
 *
 * verifyPqSignature returns valid or not with a reason, and throws
 * MalformedInput for a key that is not exactly the expected form.
 */
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { StatementError, isValidRepository, isValidTag, parseStatement } from './pq-statement.mjs';
import { TarballError, checkReleaseTarball } from './release-tarball.mjs';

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
  // Blank lines may come before the block, and white space after it. A space
  // or tab in front of the BEGIN line is "text before" it: OpenSSL refuses
  // that file, and the two verifiers must agree on accept as well as reject.
  const trimmed = text.replace(/^(?:[ \t]*\r?\n)+/, '').trimEnd();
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
 * is not exactly an SLH-DSA-SHA2-256s SubjectPublicKeyInfo. `subject` only
 * names the signed bytes in the reason ("manifest" unless told otherwise).
 */
export function verifyPqSignature({ manifest, signature, publicKeyPem, subject = 'manifest' }) {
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
    : result(false, `${ALGORITHM} signature does not verify against this ${subject} and key`);
}


// ---- Release verification (docs/PQ-RELEASE-SIGNATURE.md section 11.4) ----

/** The repository checked when --repository is not given. */
export const DEFAULT_REPOSITORY = '404SecNotFound/Keymaker-v2';

/** The OIDC issuer of GitHub Actions, the only issuer a release bundle may carry. */
export const SIGSTORE_ISSUER = 'https://token.actions.githubusercontent.com';

/** Words the --no-sigstore success line must carry (section 11.4 step 9). */
export const WEAKER_RESULT =
  'this result is weaker than the documented check against an attacker who holds only the SLH-DSA key';

const FINGERPRINT = /^[0-9a-f]{64}$/;

const NEED_BUNDLE =
  'the documented check needs the Sigstore bundle: pass --sigstore-bundle PATH (the release asset ' +
  'SHA256SUMS.sigstore), or --no-sigstore for a weaker result with no network';

/**
 * The certificate identity a release's Sigstore bundle must carry: release.yml
 * of this repository, running on this tag. The same identity
 * docs/VERIFYING.md documents for a release and release.yml checks before
 * publishing (`${{ github.server_url }}/${{ github.workflow_ref }}`).
 */
export function releaseIdentity(repository, tag) {
  return `https://github.com/${repository}/.github/workflows/release.yml@refs/tags/${tag}`;
}

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');

/**
 * The options handed to `verify()` from the `sigstore` package.
 *
 * scripts/verify-manifest.mjs used to pass the identity as a plain string. The
 * package (sigstore 5.0.1, @sigstore/verify) treats that string as a regular
 * expression and tests it unanchored, so the identity for tag v9.9.9 would
 * also match a bundle made at tag v9.9.90 or v9x9x9. Here it is escaped and
 * anchored, and makeSigstoreVerifier compares the signer's identity as a plain
 * string afterwards as well.
 */
export function sigstorePolicy(repository, tag) {
  const identity = releaseIdentity(repository, tag);
  return {
    identity,
    options: {
      certificateIssuer: SIGSTORE_ISSUER,
      certificateIdentityURI: `^${escapeRegExp(identity)}$`,
    },
  };
}

/**
 * Wrap a `verify(bundle, data, options)` function with the release policy.
 *
 * The returned function is what verifyRelease calls for step 9. It throws
 * unless `verifyImpl` resolves to a signer whose identity is exactly the
 * release identity and whose issuer is exactly GitHub Actions.
 */
export function makeSigstoreVerifier(verifyImpl) {
  return async function verifySigstore({ bundle, manifest, repository, tag }) {
    const { identity, options } = sigstorePolicy(repository, tag);
    // Only a message-signature bundle is checked against the bytes handed to
    // verify(). For a DSSE bundle (an attestation, such as the build
    // provenance release.yml also publishes under this same identity)
    // @sigstore/verify ignores those bytes entirely, so it would pass for any
    // SHA256SUMS at all.
    if (
      bundle === null ||
      typeof bundle !== 'object' ||
      Array.isArray(bundle) ||
      'dsseEnvelope' in bundle ||
      bundle.messageSignature === null ||
      typeof bundle.messageSignature !== 'object'
    ) {
      throw new Error('the bundle is not a message signature over SHA256SUMS; a DSSE attestation binds no bytes here');
    }
    const signer = await verifyImpl(bundle, Buffer.from(manifest), options);
    const san = signer?.identity?.subjectAlternativeName;
    const issuer = signer?.identity?.extensions?.issuer;
    if (san !== identity) throw new Error(`certificate identity is ${san}, expected exactly ${identity}`);
    if (issuer !== SIGSTORE_ISSUER) throw new Error(`certificate issuer is ${issuer}, expected exactly ${SIGSTORE_ISSUER}`);
    return true;
  };
}

/**
 * Step 9 with the real `sigstore` package. It needs a network: the package
 * refreshes Sigstore's TUF metadata before it verifies. Imported lazily, so
 * --no-sigstore and the tests never load it.
 */
export const realSigstoreVerifier = makeSigstoreVerifier(async (bundle, data, options) => {
  const { verify } = await import('sigstore');
  return verify(bundle, data, options);
});

const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex');
// One line, and no control bytes: a path or a quoted excerpt of a bundle can
// carry terminal escapes, which must not reach the terminal as such.
const oneLine = (text) =>
  String(text)
    .replace(/\s+/g, ' ')
    .replace(/[\x00-\x1f\x7f-\x9f]/g, '?')
    .trim();
const messageOf = (error) => (error instanceof Error ? error.message : String(error));

/**
 * Perform section 11.4 steps 1 to 9, in order, stopping at the first failure.
 *
 * Inputs, all bytes unless noted:
 *   statement, signature (null when the file is missing or unreadable, with
 *   `signatureProblem` saying why), publicKeyPem (text or bytes),
 *   expectedFingerprint (64 lowercase hex, required, no default), expectedTag,
 *   expectedRepository (defaults to DEFAULT_REPOSITORY), manifest, tarball,
 *   and exactly one of `sigstoreBundle` (bytes of the bundle JSON, together
 *   with `verifySigstore`, an async function) or `noSigstore: true`.
 *
 * Returns `{ exitCode, kind, step, line, fields }`. `kind` is OK, FAILED or
 * MALFORMED and `line` is the one line to print. `fields` (the parsed
 * statement) is set only when every step passed, so a caller cannot report a
 * field of a statement that failed.
 */
export async function verifyRelease(input) {
  const result = (exitCode, kind, step, message, fields = null) => ({
    exitCode,
    kind,
    step,
    line: oneLine(`verify-pq: ${kind}, ${message}`),
    fields,
  });
  const usage = (message) => result(2, 'MALFORMED', 'usage', `usage error: ${message}`);
  const malformed = (step, name, message) => result(2, 'MALFORMED', step, `step ${step} (${name}): ${message}`);
  const failed = (step, name, message) => result(1, 'FAILED', step, `step ${step} (${name}): ${message}`);

  const {
    statement,
    signature = null,
    signatureProblem,
    publicKeyPem,
    expectedFingerprint,
    expectedTag,
    expectedRepository = DEFAULT_REPOSITORY,
    manifest,
    tarball,
    sigstoreBundle = null,
    noSigstore = false,
    verifySigstore,
  } = input ?? {};

  // ---- Inputs ----

  if (typeof expectedFingerprint !== 'string' || !FINGERPRINT.test(expectedFingerprint)) {
    return usage(
      'the expected fingerprint is required, as 64 lowercase hex digits, from a source you trust; ' +
        'it is never taken from the key file'
    );
  }
  if (!isValidTag(expectedTag)) return usage('the expected tag must be vX.Y.Z with no leading zeros');
  if (!isValidRepository(expectedRepository)) return usage('the expected repository must be OWNER/NAME');
  if (noSigstore !== true && noSigstore !== false) return usage('noSigstore must be true or false');
  if (sigstoreBundle !== null && noSigstore) return usage('give --sigstore-bundle or --no-sigstore, not both');
  if (sigstoreBundle === null && !noSigstore) return usage(NEED_BUNDLE);
  if (sigstoreBundle !== null && typeof verifySigstore !== 'function') return usage('no Sigstore verifier was supplied');
  for (const [name, value] of [
    ['statement', statement],
    ['manifest', manifest],
    ['tarball', tarball],
    ...(sigstoreBundle !== null ? [['Sigstore bundle', sigstoreBundle]] : []),
  ]) {
    if (!(value instanceof Uint8Array)) return usage(`the ${name} must be given as bytes`);
  }
  if (signature !== null && !(signature instanceof Uint8Array)) return usage('the signature must be given as bytes or null');

  // ---- 1. The key, parsed strictly ----

  let key;
  try {
    key = parsePublicKeyPem(publicKeyPem);
  } catch (error) {
    if (error instanceof MalformedInput) return malformed(1, 'key', error.message);
    throw error;
  }

  // ---- 2. Its fingerprint is the expected one ----

  if (key.fingerprint !== expectedFingerprint) {
    return failed(
      2,
      'fingerprint',
      `the key's fingerprint ${key.fingerprint} is not the expected ${expectedFingerprint}; ` +
        'a valid signature by a key you did not expect proves nothing'
    );
  }

  // ---- 3. The signature over the statement bytes ----

  if (signature === null) {
    return failed(
      3,
      'signature',
      `no signature (${signatureProblem || 'not given'}); a release without a signature is not a release`
    );
  }
  const outcome = verifyPqSignature({ manifest: statement, signature, publicKeyPem, subject: 'statement' });
  if (!outcome.valid) return failed(3, 'signature', outcome.reason);

  // ---- 4. Only now, the statement ----

  let fields;
  try {
    fields = parseStatement(statement);
  } catch (error) {
    if (error instanceof StatementError) {
      return failed(4, 'statement', `the signed bytes are not a valid release statement: ${error.message}`);
    }
    throw error;
  }

  // ---- 5. The tag the user expects ----

  if (fields.tag !== expectedTag) {
    return failed(
      5,
      'tag',
      `the statement is for tag ${fields.tag}, not the expected ${expectedTag}; ` +
        'a validly signed statement for another release does not vouch for this one'
    );
  }

  // ---- 6. The repository ----

  if (fields.repository !== expectedRepository) {
    return failed(6, 'repository', `the statement is for ${fields.repository}, not the expected ${expectedRepository}`);
  }

  // ---- 7. SHA256SUMS ----

  const manifestHash = sha256Hex(manifest);
  if (manifestHash !== fields.sha256sumsSha256) {
    return failed(
      7,
      'SHA256SUMS',
      `SHA-256 of the given SHA256SUMS is ${manifestHash}; the statement says ${fields.sha256sumsSha256}`
    );
  }

  // ---- 8. The tarball ----

  const tarballHash = sha256Hex(tarball);
  if (tarballHash !== fields.tarballSha256) {
    return failed(8, 'tarball', `SHA-256 of the given tarball is ${tarballHash}; the statement says ${fields.tarballSha256}`);
  }
  // The hash above binds the tarball to the statement, which the SLH-DSA key
  // alone can write for any tarball. What binds it to the Sigstore half is
  // the manifest: the tarball's regular files must be the files of the
  // SHA256SUMS that step 9 verifies.
  let filesChecked;
  try {
    filesChecked = checkReleaseTarball({ tarball, manifest, tag: fields.tag, sigstoreBundle });
  } catch (error) {
    if (error instanceof TarballError) {
      return failed(8, 'tarball', `the tarball is not the tarball of the given SHA256SUMS: ${error.message}`);
    }
    throw error;
  }

  // ---- 9. The Sigstore bundle, unless explicitly skipped ----

  const identity = releaseIdentity(expectedRepository, expectedTag);
  const passed =
    `${fields.repository} ${fields.tag} at commit ${fields.commit}: key fingerprint ${key.fingerprint} is the ` +
    `expected one, the ${ALGORITHM} signature over the statement is valid, SHA256SUMS and the tarball match it, ` +
    `and the tarball's regular files are the ${filesChecked} files of SHA256SUMS, the packed SHA256SUMS, and at most ` +
    'a SHA256SUMS.sigstore and an empty .nojekyll';
  const scope = 'A pass covers the release tarball run locally, not the deployed site.';

  if (noSigstore) {
    return result(
      0,
      'OK',
      9,
      `steps 1 to 8 passed for ${passed}. Step 9 SKIPPED (--no-sigstore): the Sigstore bundle was not checked, ` +
        `so ${WEAKER_RESULT}. ${scope}`,
      fields
    );
  }

  let bundle;
  try {
    bundle = JSON.parse(Buffer.from(sigstoreBundle).toString('utf8'));
  } catch (error) {
    return malformed(9, 'Sigstore', `the Sigstore bundle is not JSON: ${messageOf(error)}`);
  }
  try {
    const verdict = await verifySigstore({ bundle, manifest, repository: expectedRepository, tag: expectedTag, identity });
    // Exactly true. Anything else, including undefined or a signer object
    // from a verifier that applied no policy, is not a pass.
    if (verdict !== true) throw new Error('the Sigstore verifier returned false or no verdict');
  } catch (error) {
    return failed(9, 'Sigstore', `the Sigstore bundle for SHA256SUMS does not verify for ${identity}: ${messageOf(error)}`);
  }

  return result(
    0,
    'OK',
    9,
    `all 9 steps passed for ${passed}, and the Sigstore bundle for SHA256SUMS verifies for ${identity}. ${scope}`,
    fields
  );
}

// ---- CLI ----

const USAGE = [
  'usage: node scripts/verify-pq-signature.mjs --statement PATH --signature PATH --key PATH',
  '         --fingerprint HEX64 --tag vX.Y.Z --manifest PATH --tarball PATH',
  '         [--repository OWNER/NAME] (--sigstore-bundle PATH | --no-sigstore)',
  '',
  '  --statement        the RELEASE-STATEMENT asset',
  '  --signature        the RELEASE-STATEMENT.slhdsa asset; missing is a failure',
  '  --key              the SLH-DSA-SHA2-256s public key (PEM)',
  '  --fingerprint      the expected key fingerprint, from a source you trust; required',
  '  --tag              the tag you believe you are checking',
  '  --manifest         the SHA256SUMS asset',
  '  --tarball          the keymaker-<tag>.tar.gz asset',
  `  --repository       defaults to ${DEFAULT_REPOSITORY}`,
  '  --sigstore-bundle  the SHA256SUMS.sigstore asset (needs a network)',
  '  --no-sigstore      skip the Sigstore check; the result is weaker',
  '',
  'Exit status: 0 every step passed, 1 a check failed, 2 usage error or unreadable input.',
].join('\n');

const VALUE_FLAGS = new Set([
  '--statement',
  '--signature',
  '--key',
  '--fingerprint',
  '--tag',
  '--manifest',
  '--tarball',
  '--repository',
  '--sigstore-bundle',
]);
const REQUIRED = ['--statement', '--signature', '--key', '--fingerprint', '--tag', '--manifest', '--tarball'];

async function main(argv) {
  const finish = (code, line, extra = '') => {
    (code === 0 ? process.stdout : process.stderr).write(`${line}\n${extra}`);
    process.exit(code);
  };
  const usageError = (message) => finish(2, oneLine(`verify-pq: MALFORMED, usage error: ${message}`), `${USAGE}\n`);

  if (argv.some((a) => a === '-h' || a === '--help')) return usageError('help requested');
  const flags = new Map();
  let noSigstore = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--no-sigstore') {
      if (noSigstore) return usageError('--no-sigstore given more than once');
      noSigstore = true;
      continue;
    }
    if (!VALUE_FLAGS.has(arg)) return usageError(`unknown argument ${JSON.stringify(arg)}`);
    if (flags.has(arg)) return usageError(`${arg} given more than once`);
    if (i + 1 >= argv.length) return usageError(`${arg} needs a value`);
    flags.set(arg, argv[++i]);
  }
  for (const flag of REQUIRED) {
    if (!flags.has(flag)) {
      return usageError(
        flag === '--fingerprint'
          ? '--fingerprint is required: the expected key fingerprint, from a source you trust. It is never taken from the key file'
          : `${flag} is required`
      );
    }
  }
  if (flags.has('--sigstore-bundle') && noSigstore) return usageError('give --sigstore-bundle or --no-sigstore, not both');
  if (!flags.has('--sigstore-bundle') && !noSigstore) return usageError(NEED_BUNDLE);

  const read = (flag) => {
    const path = flags.get(flag);
    try {
      return readFileSync(path);
    } catch (error) {
      return finish(2, oneLine(`verify-pq: MALFORMED, cannot read ${flag} ${path}: ${error.code || error.message}`));
    }
  };
  const statement = read('--statement');
  const keyBytes = read('--key');
  const manifest = read('--manifest');
  const tarball = read('--tarball');
  const sigstoreBundle = flags.has('--sigstore-bundle') ? read('--sigstore-bundle') : null;

  // Missing is a failure at step 3, not a separate state and not a usage error.
  let signature = null;
  let signatureProblem;
  try {
    signature = readFileSync(flags.get('--signature'));
  } catch (error) {
    signatureProblem = `cannot read ${flags.get('--signature')}: ${error.code || error.message}`;
  }

  const outcome = await verifyRelease({
    statement,
    signature,
    signatureProblem,
    publicKeyPem: keyBytes.toString('latin1'),
    expectedFingerprint: flags.get('--fingerprint'),
    expectedTag: flags.get('--tag'),
    expectedRepository: flags.has('--repository') ? flags.get('--repository') : DEFAULT_REPOSITORY,
    manifest,
    tarball,
    sigstoreBundle,
    noSigstore,
    verifySigstore: realSigstoreVerifier,
  });
  return finish(outcome.exitCode, outcome.line, outcome.kind === 'MALFORMED' && outcome.step === 'usage' ? `${USAGE}\n` : '');
}

// Node reports import.meta.url by the file's real path and process.argv[1] by
// the path it was given. Started through a symlink, or from a checkout under a
// symlinked directory, a plain compare is false and the script would exit 0
// having checked nothing, which a verifier's caller reads as a pass.
function isMain() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) {
  main(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`verify-pq: MALFORMED, internal error: ${oneLine(messageOf(error))}\n`);
    process.exit(2);
  });
}
