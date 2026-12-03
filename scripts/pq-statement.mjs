#!/usr/bin/env node
/**
 * The release statement: the bytes the post-quantum release signature covers.
 *
 * docs/PQ-RELEASE-SIGNATURE.md section 11.1 is normative, and this file is
 * written from that section. The owner signs this statement, not the manifest,
 * so that a signature names the repository, the tag and the commit, and commits
 * to the SHA-256 of both `SHA256SUMS` and the tarball. Without the tag, an old
 * release with a valid signature could be presented as the current one.
 *
 * There is exactly one valid encoding of a given release:
 *
 *   keymaker release statement v1
 *   repository: <owner>/<name>
 *   tag: <tag>
 *   commit: <40 lowercase hex digits>
 *   sha256sums-sha256: <64 lowercase hex digits>
 *   tarball-sha256: <64 lowercase hex digits>
 *
 * Six lines, each ending in one LF, nothing after the last LF, every byte
 * printable ASCII or LF, the fields in this order and no other. The writer
 * emits only that, and the reader refuses anything else. Nothing is
 * normalised: uppercase hex, a CR, a tab, a second space after a colon or a
 * missing final LF is an error, not something to tidy up. Two implementations
 * that build a statement from the same inputs must produce the same bytes, and
 * a reader that tidied would accept bytes the writer never emits.
 *
 * Usage:
 *   node scripts/pq-statement.mjs build --repository OWNER/NAME --tag vX.Y.Z \
 *     --commit HEX40 --manifest PATH --tarball PATH
 *
 * Writes the statement bytes to stdout. The two hashes are computed here from
 * the files, never typed in. Exit status 0 on success, 2 with one line on
 * stderr for any invalid input or unreadable file.
 */
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/** Line 1, the domain label. A signature over anything else is not a release signature. */
export const DOMAIN_LABEL = 'keymaker release statement v1';

// Explicit ASCII classes rather than \d or \w, and JavaScript's `$` without
// the m flag, which matches only at the very end of the string. (Python's `$`
// also matches before a trailing newline; a port must not copy these as is.)
const REPOSITORY = /^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,100}$/;
const TAG = /^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/;
const COMMIT = /^[0-9a-f]{40}$/;
const SHA256 = /^[0-9a-f]{64}$/;

/** The five fields after the label, in the only order allowed. */
export const FIELDS = Object.freeze([
  Object.freeze({ name: 'repository', key: 'repository', pattern: REPOSITORY, rule: '<owner>/<name>, each part [A-Za-z0-9._-]{1,100}' }),
  Object.freeze({ name: 'tag', key: 'tag', pattern: TAG, rule: 'vX.Y.Z with no leading zero in any number except a lone 0' }),
  Object.freeze({ name: 'commit', key: 'commit', pattern: COMMIT, rule: '40 lowercase hex digits' }),
  Object.freeze({ name: 'sha256sums-sha256', key: 'sha256sumsSha256', pattern: SHA256, rule: '64 lowercase hex digits' }),
  Object.freeze({ name: 'tarball-sha256', key: 'tarballSha256', pattern: SHA256, rule: '64 lowercase hex digits' }),
]);

/** The statement, or an input to it, is not exactly the form section 11.1 defines. */
export class StatementError extends Error {
  constructor(message) {
    super(message);
    this.name = 'StatementError';
  }
}

export const isValidRepository = (value) => typeof value === 'string' && REPOSITORY.test(value);
export const isValidTag = (value) => typeof value === 'string' && TAG.test(value);
export const isValidCommit = (value) => typeof value === 'string' && COMMIT.test(value);
export const isValidSha256 = (value) => typeof value === 'string' && SHA256.test(value);

/** The tarball's file name. It is derived from the tag and is not a field. */
export function tarballName(tag) {
  if (!isValidTag(tag)) {
    throw new StatementError(`tag must be ${FIELDS[1].rule}`);
  }
  return `keymaker-${tag}.tar.gz`;
}

/**
 * Build the statement bytes from the five values.
 *
 * Every value is checked against the same rule the reader applies, and an
 * invalid one is refused rather than corrected. The result is then read back
 * with parseStatement, so the writer can never emit bytes its own reader
 * refuses.
 */
export function buildStatement(fields) {
  if (fields === null || typeof fields !== 'object' || Array.isArray(fields)) {
    throw new StatementError('statement fields must be an object');
  }
  const known = new Set(FIELDS.map((f) => f.key));
  for (const key of Object.keys(fields)) {
    if (!known.has(key)) throw new StatementError(`unknown statement field ${JSON.stringify(key)}`);
  }
  const lines = [DOMAIN_LABEL];
  for (const field of FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(fields, field.key)) {
      throw new StatementError(`missing statement field ${field.key}`);
    }
    const value = fields[field.key];
    if (typeof value !== 'string') throw new StatementError(`${field.key} must be a string`);
    if (!field.pattern.test(value)) throw new StatementError(`${field.key} must be ${field.rule}`);
    lines.push(`${field.name}: ${value}`);
  }
  const bytes = Buffer.from(`${lines.join('\n')}\n`, 'latin1');
  const back = parseStatement(bytes);
  for (const field of FIELDS) {
    if (back[field.key] !== fields[field.key]) {
      throw new StatementError(`internal error: ${field.key} did not survive a round trip`);
    }
  }
  return bytes;
}

/**
 * Read statement bytes, refusing anything that is not exactly the 11.1 form.
 *
 * Takes bytes, not a string: a string has already been decoded, and decoding
 * is where a BOM or a CRLF quietly disappears. Error messages name the line
 * and the rule, and do not repeat the value, because a caller may be holding
 * a statement whose signature has not been checked yet.
 */
export function parseStatement(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new StatementError('a statement must be given as bytes');
  }
  if (bytes.length === 0) throw new StatementError('statement is empty');
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw new StatementError('statement starts with a byte order mark');
  }
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 0x0a || (b >= 0x20 && b <= 0x7e)) continue;
    const what = b === 0x0d ? 'a CR (0x0d)' : b === 0x09 ? 'a tab (0x09)' : `byte 0x${b.toString(16).padStart(2, '0')}`;
    throw new StatementError(`statement contains ${what} at offset ${i}; only printable ASCII and LF are allowed`);
  }
  if (bytes[bytes.length - 1] !== 0x0a) {
    throw new StatementError('statement does not end with LF');
  }
  const lines = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.length - 1).toString('latin1').split('\n');
  const blank = lines.indexOf('');
  if (blank !== -1) throw new StatementError(`statement has a blank line (line ${blank + 1})`);
  if (lines.length !== FIELDS.length + 1) {
    throw new StatementError(`statement has ${lines.length} lines; a statement has exactly ${FIELDS.length + 1}`);
  }
  if (lines[0] !== DOMAIN_LABEL) {
    throw new StatementError(`line 1 is not the domain label "${DOMAIN_LABEL}"`);
  }
  const out = {};
  for (let i = 0; i < FIELDS.length; i++) {
    const field = FIELDS[i];
    const line = lines[i + 1];
    const prefix = `${field.name}: `;
    if (!line.startsWith(prefix)) {
      const colon = line.indexOf(':');
      const name = colon === -1 ? null : line.slice(0, colon);
      const other = FIELDS.find((f) => f.name === name);
      if (other && other !== field) {
        throw new StatementError(`line ${i + 2} is the ${other.name} field; expected ${field.name} (fields are duplicated or out of order)`);
      }
      if (name === field.name) {
        throw new StatementError(`line ${i + 2}: ${field.name} must be followed by a colon and exactly one space`);
      }
      throw new StatementError(`line ${i + 2} is not the ${field.name} field`);
    }
    const value = line.slice(prefix.length);
    if (!field.pattern.test(value)) {
      throw new StatementError(`line ${i + 2}: ${field.name} must be ${field.rule}`);
    }
    out[field.key] = value;
  }
  return out;
}

// ---- CLI ----

const USAGE =
  'usage: node scripts/pq-statement.mjs build --repository OWNER/NAME --tag vX.Y.Z ' +
  '--commit HEX40 --manifest PATH --tarball PATH';

function main(argv) {
  const fail = (message) => {
    process.stderr.write(`pq-statement: ERROR, ${message}\n`);
    process.exitCode = 2;
  };
  if (argv[0] !== 'build') return fail(`expected the build subcommand. ${USAGE}`);
  const flags = new Map();
  const allowed = new Set(['--repository', '--tag', '--commit', '--manifest', '--tarball']);
  for (let i = 1; i < argv.length; i += 2) {
    const flag = argv[i];
    if (!allowed.has(flag)) return fail(`unknown argument ${JSON.stringify(flag)}. ${USAGE}`);
    if (flags.has(flag)) return fail(`${flag} given more than once. ${USAGE}`);
    if (i + 1 >= argv.length) return fail(`${flag} needs a value. ${USAGE}`);
    flags.set(flag, argv[i + 1]);
  }
  for (const flag of allowed) {
    if (!flags.has(flag)) return fail(`${flag} is required. ${USAGE}`);
  }
  const tag = flags.get('--tag');
  if (!isValidTag(tag)) return fail(`--tag must be ${FIELDS[1].rule}`);
  // Section 11.1, "File names": the bytes of the given path are hashed and
  // the path's name is not checked. What binds the tarball to the tag is that
  // the statement carries both.
  const hashFile = (flag) => {
    const path = flags.get(flag);
    try {
      return createHash('sha256').update(readFileSync(path)).digest('hex');
    } catch (error) {
      fail(`cannot read ${flag} ${path}: ${error.code || error.message}`);
      return null;
    }
  };
  const sha256sumsSha256 = hashFile('--manifest');
  if (sha256sumsSha256 === null) return undefined;
  const tarballSha256 = hashFile('--tarball');
  if (tarballSha256 === null) return undefined;
  let bytes;
  try {
    bytes = buildStatement({
      repository: flags.get('--repository'),
      tag,
      commit: flags.get('--commit'),
      sha256sumsSha256,
      tarballSha256,
    });
  } catch (error) {
    if (error instanceof StatementError) return fail(error.message);
    throw error;
  }
  process.stdout.write(bytes);
  return undefined;
}

// Node reports import.meta.url by the file's real path and process.argv[1] by
// the path it was given. Started through a symlink, or from a checkout under a
// symlinked directory, a plain compare is false and the script would exit 0
// having done nothing.
function isMain() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) {
  main(process.argv.slice(2));
}
