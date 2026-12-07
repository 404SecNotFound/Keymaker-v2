#!/usr/bin/env node
/**
 * Check a packed release tarball with the reader the verifier uses.
 *
 * release.yml runs this on the tarball its Package step wrote, so a release
 * that scripts/verify-pq-signature.mjs would refuse at step 8 fails in the
 * workflow instead of for the first person to verify it. It is only the
 * tarball half of that step (scripts/release-tarball.mjs): there is no
 * statement, key or signature here, and a pass says nothing about them.
 *
 * Usage:
 *   node scripts/check-release-tarball.mjs --tag vX.Y.Z --tarball PATH
 *     --manifest PATH [--sigstore-bundle PATH]
 *
 * Exit status: 0 the tarball is the tarball of the manifest, 1 it is not (the
 * reason is on stderr), 2 a usage error or a file that cannot be read.
 */
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { TarballError, checkReleaseTarball } from './release-tarball.mjs';

const USAGE =
  'usage: node scripts/check-release-tarball.mjs --tag vX.Y.Z --tarball PATH --manifest PATH [--sigstore-bundle PATH]';

function usage(message) {
  console.error(`check-release-tarball: ${message}\n${USAGE}`);
  process.exit(2);
}

let values;
try {
  ({ values } = parseArgs({
    options: {
      tag: { type: 'string' },
      tarball: { type: 'string' },
      manifest: { type: 'string' },
      'sigstore-bundle': { type: 'string' },
    },
    strict: true,
    allowPositionals: false,
  }));
} catch (error) {
  usage(error.message);
}
for (const required of ['tag', 'tarball', 'manifest']) {
  if (!values[required]) usage(`--${required} is required`);
}

function read(path, what) {
  try {
    return readFileSync(path);
  } catch (error) {
    return usage(`cannot read the ${what} ${path}: ${error.message}`);
  }
}

const tarball = read(values.tarball, 'tarball');
const manifest = read(values.manifest, 'manifest');
const sigstoreBundle = values['sigstore-bundle'] === undefined ? null : read(values['sigstore-bundle'], 'Sigstore bundle');

try {
  const files = checkReleaseTarball({ tarball, manifest, tag: values.tag, sigstoreBundle });
  console.log(`${values.tarball} is the tarball of ${values.manifest}: ${files} listed files, each with its listed hash, and nothing else.`);
} catch (error) {
  if (error instanceof TarballError) {
    console.error(`check-release-tarball: the tarball would be refused by the verifier: ${error.message}`);
    process.exit(1);
  }
  throw error;
}
