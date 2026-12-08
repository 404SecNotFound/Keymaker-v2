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
 * reason is on stderr), 2 a usage error, a tag the verifier would refuse, an
 * option given twice, a file that cannot be read, or an internal error.
 */
import { readFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { isValidTag } from './pq-statement.mjs';
import { TarballError, checkReleaseTarball } from './release-tarball.mjs';

const USAGE =
  'usage: node scripts/check-release-tarball.mjs --tag vX.Y.Z --tarball PATH --manifest PATH [--sigstore-bundle PATH]';
const TAG_RULE = 'vX.Y.Z with no leading zero in any number except a lone 0';

/**
 * The command line. `check` and the two writers are parameters so that a test
 * can make the reader fail in a way a real archive cannot; the entry point
 * below passes the real ones. Returns the exit status.
 */
export function runCli(argv, { check = checkReleaseTarball, out = console.log, err = console.error } = {}) {
  const usage = (message) => {
    err(`check-release-tarball: ${message}\n${USAGE}`);
    return 2;
  };

  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      options: {
        tag: { type: 'string' },
        tarball: { type: 'string' },
        manifest: { type: 'string' },
        'sigstore-bundle': { type: 'string' },
      },
      strict: true,
      allowPositionals: false,
      tokens: true,
    });
  } catch (error) {
    return usage(error.message);
  }
  // As the verifier does: an option given twice is an error, not the last one.
  const seen = new Set();
  for (const token of parsed.tokens) {
    if (token.kind !== 'option') continue;
    if (seen.has(token.name)) return usage(`--${token.name} given more than once`);
    seen.add(token.name);
  }
  const { values } = parsed;
  for (const required of ['tag', 'tarball', 'manifest']) {
    if (!values[required]) return usage(`--${required} is required`);
  }
  // The tag the verifier accepts, and nothing else: it names the top directory.
  if (!isValidTag(values.tag)) return usage(`--tag must be ${TAG_RULE}`);

  const files = {};
  for (const [key, what] of [['tarball', 'tarball'], ['manifest', 'manifest'], ['sigstore-bundle', 'Sigstore bundle']]) {
    if (values[key] === undefined) {
      files[key] = null;
      continue;
    }
    try {
      files[key] = readFileSync(values[key]);
    } catch (error) {
      return usage(`cannot read the ${what} ${values[key]}: ${error.message}`);
    }
  }

  try {
    const count = check({ tarball: files.tarball, manifest: files.manifest, tag: values.tag, sigstoreBundle: files['sigstore-bundle'] });
    out(`${values.tarball} is the tarball of ${values.manifest}: ${count} listed files, each with its listed hash, and nothing else.`);
    return 0;
  } catch (error) {
    if (error instanceof TarballError) {
      err(`check-release-tarball: the tarball would be refused by the verifier: ${error.message}`);
      return 1;
    }
    // Not a verdict on the tarball: the checker itself failed. Say so in a line
    // and do not let it pass for a refusal.
    err(`check-release-tarball: internal error, the tarball was not checked: ${error instanceof Error ? error.message : String(error)}`);
    return 2;
  }
}

function isMain() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) process.exitCode = runCli(process.argv.slice(2));
