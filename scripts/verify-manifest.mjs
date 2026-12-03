#!/usr/bin/env node
/**
 * Verify a deployed Keymaker build against its signed manifest.
 *
 * Answers two independent questions, and it is worth being precise about which
 * is which, because they fail for different reasons and mean different things:
 *
 *  1. **Do the files match the manifest?** Every file in out/ is hashed and
 *     compared. A mismatch means the artifact was altered after it was built.
 *  2. **Was the manifest signed by this repository's deploy workflow?** The
 *     Sigstore bundle is verified against the manifest bytes, and the signing
 *     certificate's identity is checked. A mismatch means someone else signed
 *     it — which is exactly the case a signature exists to catch.
 *
 * Check (1) alone proves internal consistency and nothing more: anyone
 * tampering with the site would simply regenerate the manifest. Check (2) alone
 * proves a manifest was signed but says nothing about the files beside it. Both
 * together are the claim.
 *
 * Neither is a substitute for reproducibility. That the deployed artifact came
 * from *this workflow* does not establish it came from the *published source* —
 * for that, rebuild the commit and compare manifests. `npm run
 * verify:reproducible` is the guard that keeps rebuilding possible.
 *
 * Usage:
 *   node scripts/verify-manifest.mjs            # verify ./out
 *   node scripts/verify-manifest.mjs <dir>      # verify a downloaded copy
 *
 * Importing this file runs nothing. The CLI below runs only when this file is
 * the program node was started with, so scripts/verify-manifest-sigstore-test.mjs
 * can drive the signature policy with a stubbed `verify` and no network.
 */
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, relative, sep } from 'node:path';

/**
 * Who is allowed to have signed this.
 *
 * The certificate identity is the whole point of keyless signing: it is not
 * "some key we published", which only relocates the trust problem, but "the
 * deploy workflow of this repository, running on GitHub". Overridable so a fork
 * can verify its own deployments rather than being told a legitimate build is
 * forged.
 */
export const DEFAULT_ISSUER = 'https://token.actions.githubusercontent.com';
export const DEFAULT_IDENTITY =
  'https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/deploy.yml@refs/heads/main';

/**
 * The issuer and identity this run expects. An override is a literal value,
 * compared byte for byte with the certificate, never a pattern. release.yml
 * sets KEYMAKER_CERT_IDENTITY to `${{ github.server_url }}/${{ github.workflow_ref }}`
 * and docs/VERIFYING.md gives users the same release.yml URL; both are exact
 * strings. An empty value falls back to the default, as it always has.
 */
export function expectedSigner(env = process.env) {
  return {
    issuer: env.KEYMAKER_CERT_ISSUER || DEFAULT_ISSUER,
    identity: env.KEYMAKER_CERT_IDENTITY || DEFAULT_IDENTITY,
  };
}

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');

/**
 * The options handed to `verify()` from the `sigstore` package.
 *
 * The package (sigstore 5.0.1, @sigstore/verify 4.1.3, dist/policy.js) treats
 * `certificateIdentityURI` as a regular expression and tests it unanchored, so
 * the plain identity for tag v2.4.0 would also accept a certificate made at
 * v2.4.0x, one with anything in front of it, or one at v2x4x0. Escaped and
 * anchored here, and the signer verify() returns is compared as a plain string
 * afterwards as well, so neither check depends on the other being right.
 */
export function sigstoreOptions({ issuer, identity }) {
  return {
    certificateIssuer: issuer,
    certificateIdentityURI: `^${escapeRegExp(identity)}$`,
  };
}

/**
 * Throw unless `bundle` is a message-signature bundle: a JSON object with a
 * `messageSignature` object and no `dsseEnvelope`.
 *
 * Only a message signature is checked against the bytes handed to verify().
 * For a DSSE bundle (an attestation) @sigstore/verify never looks at those
 * bytes, so it would pass for any SHA256SUMS at all. release.yml publishes a
 * build-provenance attestation that names SHA256SUMS under the very same
 * certificate identity and issuer as the manifest signature, so no identity
 * check can tell the two apart. The bundle's shape is the only discriminator.
 *
 * The mediaType and the certificate's location are deliberately not checked:
 * the genuine manifest bundles are version 0.2 with an x509CertificateChain,
 * and a later client may write 0.3 with a single certificate.
 */
export function assertMessageSignatureBundle(bundle) {
  if (bundle === null || typeof bundle !== 'object' || Array.isArray(bundle)) {
    throw new Error('SHA256SUMS.sigstore is not a Sigstore bundle (expected a JSON object)');
  }
  if ('dsseEnvelope' in bundle) {
    throw new Error(
      'SHA256SUMS.sigstore is a DSSE attestation bundle, not a message signature over SHA256SUMS. ' +
        "An attestation does not bind the manifest's bytes, so it vouches for no particular SHA256SUMS " +
        'and is refused without being checked'
    );
  }
  if (bundle.messageSignature === null || typeof bundle.messageSignature !== 'object') {
    throw new Error(
      'SHA256SUMS.sigstore carries no messageSignature, so it holds no signature over the bytes of SHA256SUMS'
    );
  }
}

/**
 * Step 2 with an injected `verify(bundle, data, options)`: the real one from
 * the `sigstore` package in the CLI, a stub in the tests. Resolves to the
 * signer, or throws with the reason. The bundle shape is refused before
 * `verifyImpl` is ever called.
 */
export async function verifyManifestSignature({ bundle, manifest, issuer, identity, verifyImpl }) {
  assertMessageSignatureBundle(bundle);
  const signer = await verifyImpl(bundle, Buffer.from(manifest), sigstoreOptions({ issuer, identity }));
  // Property names as @sigstore/verify dist/key/index.js getSigner builds them.
  const san = signer?.identity?.subjectAlternativeName;
  const signerIssuer = signer?.identity?.extensions?.issuer;
  if (san !== identity) throw new Error(`certificate identity is ${san}, expected exactly ${identity}`);
  if (signerIssuer !== issuer) throw new Error(`certificate issuer is ${signerIssuer}, expected exactly ${issuer}`);
  return signer;
}

const SELF = new Set(['SHA256SUMS', 'SHA256SUMS.sigstore']);

// Deploy-control files the manifest deliberately omits (see
// build-manifest.mjs). A mirror of the live site never has `.nojekyll`:
// Pages consumes it and serves 404 for it, but the release tarball and a
// local out/ legitimately do, and neither is "unsigned" for carrying it.
const DEPLOY_CONTROL = new Set(['.nojekyll']);

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}

function fail(message) {
  console.error(`verify: FAILED — ${message}`);
  process.exit(1);
}

async function main() {
  // `--files-only` stops after step 1. The sign jobs run it before they sign:
  // the file-vs-manifest check used to run only after `sign-manifest.mjs`, so a
  // tampered artifact earned a Rekor-logged signature over an honest manifest
  // before anything refused it. Checking first means nothing gets signed that
  // does not already match.
  const FILES_ONLY = process.argv.includes('--files-only');
  const DIR =
    process.argv.slice(2).find((a) => !a.startsWith('--')) ||
    join(dirname(fileURLToPath(import.meta.url)), '..', 'out');
  const MANIFEST = join(DIR, 'SHA256SUMS');
  const BUNDLE = join(DIR, 'SHA256SUMS.sigstore');
  const { issuer: EXPECTED_ISSUER, identity: EXPECTED_IDENTITY } = expectedSigner();

  let manifestBytes;
  try {
    manifestBytes = readFileSync(MANIFEST);
  } catch {
    fail(`no SHA256SUMS in ${DIR}`);
  }

  // ---- 1. Files match the manifest ----

  const expected = new Map();
  for (const line of manifestBytes.toString('utf8').split('\n')) {
    if (!line.trim()) continue;
    const m = /^([a-f0-9]{64})\s\s(.+)$/.exec(line);
    if (!m) fail(`unparseable manifest line: ${line.slice(0, 80)}`);
    expected.set(m[2], m[1]);
  }

  const present = new Map();
  for (const abs of walk(DIR)) {
    const rel = relative(DIR, abs).split(sep).join('/');
    if (SELF.has(rel) || DEPLOY_CONTROL.has(rel)) continue;
    present.set(rel, createHash('sha256').update(readFileSync(abs)).digest('hex'));
  }

  const missing = [...expected.keys()].filter((f) => !present.has(f));
  const unexpected = [...present.keys()].filter((f) => !expected.has(f));
  const altered = [...expected.keys()].filter(
    (f) => present.has(f) && present.get(f) !== expected.get(f)
  );

  for (const f of missing) console.error(`  missing:   ${f}`);
  // An extra file is not cosmetic: it is a file nobody signed for, served from
  // the same origin, under the same CSP, by a tool whose entire claim is that
  // nothing unexpected runs.
  for (const f of unexpected) console.error(`  unsigned:  ${f}`);
  for (const f of altered) console.error(`  altered:   ${f}`);

  if (missing.length || unexpected.length || altered.length) {
    fail(
      `${missing.length} missing, ${unexpected.length} unsigned, ${altered.length} altered ` +
        `out of ${expected.size} files`
    );
  }
  console.log(`verify: ${expected.size} files match the manifest`);
  if (FILES_ONLY) {
    console.log('verify: files only, signature not checked (--files-only)');
    process.exit(0);
  }

  // ---- 2. The manifest was signed by the expected identity ----

  let bundle;
  try {
    bundle = JSON.parse(readFileSync(BUNDLE, 'utf8'));
  } catch {
    fail(
      `no SHA256SUMS.sigstore in ${DIR}. The files are internally consistent, ` +
        'but nothing establishes who produced them.'
    );
  }

  try {
    await verifyManifestSignature({
      bundle,
      manifest: manifestBytes,
      issuer: EXPECTED_ISSUER,
      identity: EXPECTED_IDENTITY,
      // Loaded only here, after the bundle's shape has been accepted, so
      // --files-only and the tests never load it.
      verifyImpl: async (b, data, options) => {
        const { verify } = await import('sigstore');
        return verify(b, data, options);
      },
    });
  } catch (error) {
    fail(
      `signature check failed: ${error instanceof Error ? error.message : String(error)}\n` +
        `  expected issuer:   ${EXPECTED_ISSUER}\n` +
        `  expected identity: ${EXPECTED_IDENTITY}`
    );
  }

  console.log(`verify: signature valid — signed by ${EXPECTED_IDENTITY}`);
  console.log('verify: OK');
}

// Both sides through realpath: node reports the main module by the path it was
// given, import.meta.url by its real path, and a checkout under a symlinked
// directory must still run the CLI rather than exit 0 having checked nothing.
function isMain() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) {
  await main();
}
