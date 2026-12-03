#!/usr/bin/env node
/**
 * The gate on the signature half of scripts/verify-manifest.mjs.
 *
 * That script runs in the sign job of both deploy.yml and release.yml, right
 * after signing, and users run it per docs/VERIFYING.md. Pull request CI never
 * reaches a sign job, so this file is the only place its signature policy is
 * exercised before a publish depends on it. No network: the `verify` from the
 * `sigstore` package needs Sigstore's TUF repository, so it is injected and
 * stubbed here, and the pinned package's own policy code is driven directly
 * with the options the script builds.
 *
 * Two weaknesses it holds shut:
 *
 *  1. @sigstore/verify (dist/policy.js) tests `certificateIdentityURI` as an
 *     unanchored regular expression. A plain identity for tag v2.4.0 accepts a
 *     certificate at v2.4.0 with a suffix, with a prefix, or at v2x4x0. The
 *     script escapes and anchors the pattern, then compares the signer's SAN
 *     and issuer with `===`.
 *  2. For a DSSE bundle the package never binds the bytes handed to verify().
 *     release.yml publishes a build-provenance attestation naming SHA256SUMS
 *     under the same SAN and issuer as the manifest signature, so only the
 *     bundle's shape can tell them apart. The script refuses anything that is
 *     not a message signature before the package sees it.
 *
 * Every refusal asserts a fragment of its reason, so a check that was removed
 * cannot hide behind a later one failing for a different reason.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  DEFAULT_IDENTITY,
  DEFAULT_ISSUER,
  assertMessageSignatureBundle,
  expectedSigner,
  sigstoreOptions,
  verifyManifestSignature,
} from './verify-manifest.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SCRIPT = join(ROOT, 'scripts', 'verify-manifest.mjs');
const require = createRequire(join(ROOT, 'package.json'));

let failures = 0;
function check(label, ok, detail = '') {
  console.log(`  ${ok ? 'ok  ' : 'FAIL'} ${label}${ok || !detail ? '' : ` (${detail})`}`);
  if (!ok) failures++;
}

// ---------------------------------------------------------------------------
// The real identities
// ---------------------------------------------------------------------------
//
// Read out of real certificates with the pinned @sigstore/core parser, the
// same code path getSigner uses:
//   RELEASE_SAN from the SHA256SUMS.sigstore asset of release v2.4.0 (92 bytes),
//   DEPLOY_SAN from SHA256SUMS.sigstore served by the live site (90 bytes),
//   ISSUER from the Fulcio issuer extension of both (43 bytes).
// The build-provenance attestation of release v2.4.0 carries RELEASE_SAN and
// ISSUER too, which is why weakness 2 cannot be closed by identity alone.
const RELEASE_SAN = 'https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/release.yml@refs/tags/v2.4.0';
const DEPLOY_SAN = 'https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/deploy.yml@refs/heads/main';
const ISSUER = 'https://token.actions.githubusercontent.com';

console.log('\nThe identity the script expects (release v2.4.0 and the live site)\n');

check('the real SANs and issuer have the lengths read from the certificates',
  RELEASE_SAN.length === 92 && DEPLOY_SAN.length === 90 && ISSUER.length === 43);

const noEnv = expectedSigner({});
check('deploy: with no env the expected identity is exactly the live site SAN', noEnv.identity === DEPLOY_SAN && DEFAULT_IDENTITY === DEPLOY_SAN);
check('deploy: with no env the expected issuer is exactly the real issuer', noEnv.issuer === ISSUER && DEFAULT_ISSUER === ISSUER);

// release.yml sets KEYMAKER_CERT_IDENTITY to
// `${{ github.server_url }}/${{ github.workflow_ref }}`. GitHub documents
// workflow_ref as `<owner>/<repo>/.github/workflows/<file>@<ref>`.
const releaseEnv = {
  KEYMAKER_CERT_IDENTITY: `${'https://github.com'}/${'404SecNotFound/Keymaker-v2/.github/workflows/release.yml@refs/tags/v2.4.0'}`,
};
const release = expectedSigner(releaseEnv);
check('release: the release.yml env value is used as the expected identity, unchanged', release.identity === releaseEnv.KEYMAKER_CERT_IDENTITY);
check('release: that expected identity is exactly the v2.4.0 release SAN', release.identity === RELEASE_SAN);
check('release: the expected issuer is exactly the real issuer', release.issuer === ISSUER);

const docsEnv = { KEYMAKER_CERT_IDENTITY: 'https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/release.yml@refs/tags/v2.0.0' };
check('docs/VERIFYING.md release form: the override is taken literally', expectedSigner(docsEnv).identity === docsEnv.KEYMAKER_CERT_IDENTITY);
check('an empty override falls back to the default, as before', expectedSigner({ KEYMAKER_CERT_IDENTITY: '', KEYMAKER_CERT_ISSUER: '' }).identity === DEPLOY_SAN);
check('the issuer override is taken literally', expectedSigner({ KEYMAKER_CERT_ISSUER: 'https://issuer.example' }).issuer === 'https://issuer.example');

// ---------------------------------------------------------------------------
// The pattern handed to the package, through the package's own code
// ---------------------------------------------------------------------------

console.log('\nThe identity pattern, through the pinned @sigstore/verify policy code\n');

const policyJs = require('@sigstore/verify/dist/policy.js');
const sigstoreConfig = require('sigstore/dist/config.js');
const { Verifier } = require('@sigstore/verify');

const passesPackageSan = (options, san) => {
  try {
    policyJs.verifySubjectAlternativeName(options.certificateIdentityURI, san);
    return true;
  } catch {
    return false;
  }
};
// createVerificationPolicy turns verify()'s options into the policy, and
// Verifier#verifyPolicy applies it to the signer identity: the exact path the
// real verify() takes after the signature itself has checked out.
const passesPackagePolicy = (options, identity) => {
  try {
    Verifier.prototype.verifyPolicy.call(null, sigstoreConfig.createVerificationPolicy(options), identity);
    return true;
  } catch {
    return false;
  }
};

const releaseOptions = sigstoreOptions(release);
const deployOptions = sigstoreOptions(noEnv);
check('the release pattern is anchored at both ends', releaseOptions.certificateIdentityURI.startsWith('^') && releaseOptions.certificateIdentityURI.endsWith('$'));
check('the release pattern escapes every dot', !/[^\\]\./.test(releaseOptions.certificateIdentityURI), releaseOptions.certificateIdentityURI);
check('the issuer option is the expected issuer, unchanged', releaseOptions.certificateIssuer === ISSUER && deployOptions.certificateIssuer === ISSUER);
check('the genuine release SAN passes the package SAN check with the escaped anchored pattern', passesPackageSan(releaseOptions, RELEASE_SAN));
check('the genuine live site SAN passes the package SAN check with the escaped anchored pattern', passesPackageSan(deployOptions, DEPLOY_SAN));
check('the genuine release identity passes the package policy end to end',
  passesPackagePolicy(releaseOptions, { subjectAlternativeName: RELEASE_SAN, extensions: { issuer: ISSUER } }));
check('the genuine live site identity passes the package policy end to end',
  passesPackagePolicy(deployOptions, { subjectAlternativeName: DEPLOY_SAN, extensions: { issuer: ISSUER } }));

const lookalikes = [
  ['an extended tag (v2.4.0 then v2.4.01)', RELEASE_SAN.replace('v2.4.0', 'v2.4.01')],
  ['a suffix after the tag', `${RELEASE_SAN}-rc1`],
  ['prefix junk in front of it', `x${RELEASE_SAN}`],
  ['another URL wrapped around it', `https://evil.example/?u=${RELEASE_SAN}`],
  ['dots used as wildcards (v2x4x0)', RELEASE_SAN.replace('v2.4.0', 'v2x4x0')],
  ['a dot used as a wildcard in the host (githubxcom)', RELEASE_SAN.replace('github.com', 'githubxcom')],
  ['the live site SAN', DEPLOY_SAN],
  ['the same file on a branch named like the tag', RELEASE_SAN.replace('refs/tags', 'refs/heads')],
];
for (const [name, san] of lookalikes) {
  check(`the package SAN check refuses ${name}`, !passesPackageSan(releaseOptions, san), san);
}
check('the package SAN check refuses a live site SAN with a suffix', !passesPackageSan(deployOptions, `${DEPLOY_SAN}-evil`));
check('the package policy refuses the genuine SAN under another issuer',
  !passesPackagePolicy(releaseOptions, { subjectAlternativeName: RELEASE_SAN, extensions: { issuer: 'https://issuer.example' } }));
// The hole itself, so this file notices if the package ever changes under it.
check('a plain unescaped identity (the old options) does let the package accept v2.4.01 and v2x4x0',
  passesPackageSan({ certificateIdentityURI: RELEASE_SAN }, RELEASE_SAN.replace('v2.4.0', 'v2.4.01')) &&
    passesPackageSan({ certificateIdentityURI: RELEASE_SAN }, RELEASE_SAN.replace('v2.4.0', 'v2x4x0')));

// ---------------------------------------------------------------------------
// verifyManifestSignature with a stubbed verify()
// ---------------------------------------------------------------------------

console.log('\nThe signature step, with verify() stubbed\n');

// The genuine manifest bundles (release v2.4.0 and the live site), reduced to
// their structural keys: version 0.2, the certificate in x509CertificateChain.
const genuineV02 = () => ({
  mediaType: 'application/vnd.dev.sigstore.bundle+json;version=0.2',
  verificationMaterial: {
    x509CertificateChain: { certificates: [{ rawBytes: 'MIIC' }] },
    tlogEntries: [{ logIndex: '1' }],
    timestampVerificationData: {},
  },
  messageSignature: { messageDigest: { algorithm: 'SHA2_256', digest: 'AA==' }, signature: 'MEUC' },
});
// The build-provenance attestation of release v2.4.0, reduced the same way:
// version 0.3, a DSSE envelope, the certificate under the singular key.
const realAttestation = () => ({
  mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
  verificationMaterial: { tlogEntries: [{ logIndex: '1' }], timestampVerificationData: {}, certificate: { rawBytes: 'MIIC' } },
  dsseEnvelope: { payload: 'e30=', payloadType: 'application/vnd.in-toto+json', signatures: [{ sig: 'MEUC' }] },
});
// A later client may write a message signature as version 0.3 with a single
// certificate. Nothing in the policy depends on the version, so it must pass.
const messageV03 = () => ({
  mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
  verificationMaterial: { tlogEntries: [{ logIndex: '1' }], certificate: { rawBytes: 'MIIC' } },
  messageSignature: { messageDigest: { algorithm: 'SHA2_256', digest: 'AA==' }, signature: 'MEUC' },
});

const MANIFEST = Buffer.from('0'.repeat(64) + '  index.html\n');
const signerOf = (san, issuer = ISSUER) => ({ identity: { subjectAlternativeName: san, extensions: { issuer } } });

/**
 * A permissive stub: returns `signer` whatever the options say, the way a
 * package with a looser policy would. What it lets through, only the script's
 * own comparison can stop.
 */
function stub(signer) {
  const calls = [];
  const impl = async (bundle, data, options) => {
    calls.push({ bundle, data, options });
    return signer;
  };
  return { calls, impl };
}

async function outcome({ bundle, signer, expect = release, manifest = MANIFEST }) {
  const s = stub(signer);
  try {
    const result = await verifyManifestSignature({ bundle, manifest, issuer: expect.issuer, identity: expect.identity, verifyImpl: s.impl });
    return { ok: true, result, calls: s.calls };
  } catch (error) {
    return { ok: false, message: error instanceof Error ? error.message : String(error), calls: s.calls };
  }
}

{
  const o = await outcome({ bundle: genuineV02(), signer: signerOf(RELEASE_SAN) });
  check('a genuine-shaped v0.2 bundle (x509CertificateChain) signed by the release SAN is accepted', o.ok, o.message);
  check('verify() was called exactly once', o.calls.length === 1);
  const call = o.calls[0];
  check('verify() received the manifest bytes as a Buffer', call && Buffer.isBuffer(call.data) && call.data.equals(MANIFEST));
  check('verify() received the escaped anchored pattern and the issuer',
    call && call.options.certificateIdentityURI === releaseOptions.certificateIdentityURI && call.options.certificateIssuer === ISSUER,
    call && JSON.stringify(call.options));
}
{
  const o = await outcome({ bundle: genuineV02(), signer: signerOf(DEPLOY_SAN), expect: expectedSigner({}) });
  check('deploy: with no env a bundle signed by the live site SAN is accepted', o.ok, o.message);
}
{
  const o = await outcome({ bundle: messageV03(), signer: signerOf(RELEASE_SAN) });
  check('a v0.3 message-signature bundle with a single certificate is accepted (no mediaType is required)', o.ok, o.message);
}

const sanRefusals = [
  ['an extended tag (v2.4.01)', RELEASE_SAN.replace('v2.4.0', 'v2.4.01')],
  ['a suffix after the tag', `${RELEASE_SAN}-rc1`],
  ['prefix junk', `x${RELEASE_SAN}`],
  ['dots as wildcards (v2x4x0)', RELEASE_SAN.replace('v2.4.0', 'v2x4x0')],
  ['the live site SAN', DEPLOY_SAN],
  ['no SAN at all', undefined],
];
for (const [name, san] of sanRefusals) {
  const o = await outcome({ bundle: genuineV02(), signer: signerOf(san) });
  check(`a signer with ${name} is refused by the exact SAN comparison`, !o.ok && /certificate identity is .*expected exactly/.test(o.message), o.message);
}
{
  const o = await outcome({ bundle: genuineV02(), signer: signerOf(RELEASE_SAN, 'https://issuer.example') });
  check('a signer with the genuine SAN and the wrong issuer is refused by the exact issuer comparison',
    !o.ok && /certificate issuer is https:\/\/issuer\.example, expected exactly/.test(o.message), o.message);
}
{
  const o = await outcome({ bundle: genuineV02(), signer: signerOf(RELEASE_SAN, `${ISSUER}/`) });
  check('an issuer with a trailing slash is refused', !o.ok && /certificate issuer is/.test(o.message), o.message);
}
{
  const o = await outcome({ bundle: genuineV02(), signer: { identity: { subjectAlternativeName: RELEASE_SAN } } });
  check('a signer with no issuer extension is refused', !o.ok && /certificate issuer is undefined/.test(o.message), o.message);
}
{
  const o = await outcome({ bundle: genuineV02(), signer: undefined });
  check('verify() resolving to nothing is refused', !o.ok && /certificate identity is undefined/.test(o.message), o.message);
}
{
  const s = stub(signerOf(RELEASE_SAN));
  s.impl = async () => {
    throw new Error('signature verification failed');
  };
  let message = '';
  try {
    await verifyManifestSignature({ bundle: genuineV02(), manifest: MANIFEST, ...release, verifyImpl: s.impl });
  } catch (error) {
    message = error.message;
  }
  check("verify() throwing propagates its reason", message === 'signature verification failed', message);
}

console.log('\nOnly a message signature reaches verify()\n');

const shapeRefusals = [
  ['the real attestation shape (DSSE, v0.3, singular certificate)', realAttestation(), /DSSE attestation bundle.*does not bind the manifest's bytes/],
  ['a v0.2 bundle with a DSSE envelope', { ...genuineV02(), messageSignature: undefined, dsseEnvelope: realAttestation().dsseEnvelope }, /DSSE attestation/],
  ['a bundle with both messageSignature and dsseEnvelope', { ...genuineV02(), dsseEnvelope: realAttestation().dsseEnvelope }, /DSSE attestation/],
  ['a bundle with dsseEnvelope set to null beside a messageSignature', { ...genuineV02(), dsseEnvelope: null }, /DSSE attestation/],
  ['a bundle with neither', (() => { const b = genuineV02(); delete b.messageSignature; return b; })(), /no messageSignature/],
  ['a bundle whose messageSignature is null', { ...genuineV02(), messageSignature: null }, /no messageSignature/],
  ['a bundle whose messageSignature is a string', { ...genuineV02(), messageSignature: 'MEUC' }, /no messageSignature/],
  ['null', null, /not a Sigstore bundle/],
  ['an array', [genuineV02()], /not a Sigstore bundle/],
  ['a string', 'messageSignature', /not a Sigstore bundle/],
  ['a number', 7, /not a Sigstore bundle/],
  ['undefined', undefined, /not a Sigstore bundle/],
];
for (const [name, bundle, reason] of shapeRefusals) {
  const o = await outcome({ bundle, signer: signerOf(RELEASE_SAN) });
  check(`${name} is refused`, !o.ok && reason.test(o.message), o.message);
  check(`${name}: verify() was never called`, o.calls.length === 0, `${o.calls.length} calls`);
}
{
  let threw = false;
  try {
    assertMessageSignatureBundle(genuineV02());
  } catch {
    threw = true;
  }
  check('assertMessageSignatureBundle accepts the genuine shape on its own', !threw);
}

// ---------------------------------------------------------------------------
// The CLI: still a CLI, and importing it runs nothing
// ---------------------------------------------------------------------------

console.log('\nThe command line, unchanged for a genuine run (no network)\n');

const work = mkdtempSync(join(tmpdir(), 'verify-manifest-test-'));
try {
  const site = join(work, 'site');
  mkdirSync(site);
  const page = Buffer.from('<!doctype html><title>t</title>\n');
  writeFileSync(join(site, 'index.html'), page);
  writeFileSync(join(site, 'SHA256SUMS'), `${createHash('sha256').update(page).digest('hex')}  index.html\n`);

  const run = (args, env = {}, script = SCRIPT) => {
    const childEnv = { ...process.env, ...env };
    for (const key of ['KEYMAKER_CERT_IDENTITY', 'KEYMAKER_CERT_ISSUER']) if (!(key in env)) delete childEnv[key];
    return spawnSync(process.execPath, [script, ...args], { cwd: work, env: childEnv, encoding: 'utf8', timeout: 60_000 });
  };

  {
    const r = run([site, '--files-only']);
    check('--files-only exits 0 with the same two lines as before',
      r.status === 0 && r.stdout === 'verify: 1 files match the manifest\nverify: files only, signature not checked (--files-only)\n' && r.stderr === '',
      `status ${r.status}, stdout ${JSON.stringify(r.stdout)}, stderr ${JSON.stringify(r.stderr)}`);
  }
  {
    const link = join(work, 'linked-verify-manifest.mjs');
    symlinkSync(SCRIPT, link);
    const r = run([site, '--files-only'], {}, link);
    check('started through a symlink, the CLI still runs rather than exiting 0 unchecked',
      r.status === 0 && r.stdout.startsWith('verify: 1 files match the manifest\n'),
      `status ${r.status}, stdout ${JSON.stringify(r.stdout)}`);
  }
  {
    const r = run([site]);
    check('with no bundle the CLI exits 1 and says so',
      r.status === 1 && r.stderr.includes('no SHA256SUMS.sigstore in'), `status ${r.status}, stderr ${JSON.stringify(r.stderr)}`);
  }
  {
    writeFileSync(join(site, 'SHA256SUMS.sigstore'), JSON.stringify(realAttestation()));
    const r = run([site], { KEYMAKER_CERT_IDENTITY: RELEASE_SAN });
    check('with the attestation as the bundle the CLI exits 1, refusing it before any Sigstore lookup',
      r.status === 1 &&
        r.stderr.startsWith('verify: FAILED') &&
        r.stderr.includes('signature check failed: SHA256SUMS.sigstore is a DSSE attestation bundle') &&
        r.stderr.includes("does not bind the manifest's bytes") &&
        r.stderr.includes(`  expected identity: ${RELEASE_SAN}`),
      `status ${r.status}, stderr ${JSON.stringify(r.stderr)}`);
  }
  {
    writeFileSync(join(site, 'SHA256SUMS.sigstore'), 'null');
    const r = run([site]);
    check('with a bundle of JSON null the CLI exits 1 and names the reason',
      r.status === 1 && r.stderr.includes('not a Sigstore bundle') && r.stderr.includes(`  expected identity: ${DEPLOY_SAN}`),
      `status ${r.status}, stderr ${JSON.stringify(r.stderr)}`);
  }
  {
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', `await import(${JSON.stringify(SCRIPT)}); console.log('imported');`], {
      cwd: work,
      encoding: 'utf8',
      timeout: 60_000,
    });
    check('importing the script runs no CLI', r.status === 0 && r.stdout === 'imported\n' && r.stderr === '',
      `status ${r.status}, stdout ${JSON.stringify(r.stdout)}, stderr ${JSON.stringify(r.stderr)}`);
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}

console.log(failures ? `\n${failures} check(s) FAILED\n` : '\nall verify-manifest signature checks passed\n');
process.exit(failures ? 1 : 0);
