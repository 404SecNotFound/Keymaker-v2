#!/usr/bin/env node
/**
 * Optional post-release timestamp for the canonical release statement.
 * First authenticate SHA256SUMS with the tag's Sigstore identity. This tool
 * checks the archive and the timestamp only. See docs/RELEASE-TIMESTAMPS.md.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  closeSync, constants, fstatSync, linkSync, lstatSync, mkdtempSync, openSync,
  readSync, realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildStatement, isValidCommit, isValidTag, tarballName } from './pq-statement.mjs';
import { checkReleaseTarball, MAX_DECOMPRESSED_BYTES, MAX_MEMBERS, MAX_NAME_BYTES } from './release-tarball.mjs';

const USAGE = 'usage: node scripts/release-timestamp.mjs verify TAG COMMIT DIR\n' +
  '       node scripts/release-timestamp.mjs stamp|upgrade TAG COMMIT DIR --allow-calendars';
const STATEMENT = 'RELEASE-STATEMENT';
const PROOF = 'RELEASE-STATEMENT.ots';
const PENDING = 'RELEASE-STATEMENT.pending.ots';
const MAX_PROOF = 256 * 1024;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

// Bound inputs before allocation and refuse links, devices and pipes.
function readAsset(dir, name, limit) {
  const fd = openSync(join(dir, name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const file = fstatSync(fd);
    if (!file.isFile() || file.size < 1 || file.size > limit) throw new Error('Invalid size or type for ' + name);
    const bytes = Buffer.alloc(file.size);
    let offset = 0;
    while (offset < bytes.length) {
      const n = readSync(fd, bytes, offset, bytes.length - offset);
      if (!n) throw new Error('Truncated ' + name);
      offset += n;
    }
    if (fstatSync(fd).size !== bytes.length) throw new Error('Size changed for ' + name);
    return bytes;
  } finally {
    closeSync(fd);
  }
}

function statementFor(dir, tag, commit) {
  const manifest = readAsset(dir, 'SHA256SUMS', MAX_NAME_BYTES + 67 * MAX_MEMBERS);
  const tarball = readAsset(dir, tarballName(tag), MAX_DECOMPRESSED_BYTES);
  checkReleaseTarball({ manifest, tarball, tag });
  return buildStatement({
    repository: '404SecNotFound/Keymaker-v2', tag, commit,
    sha256sumsSha256: sha256(manifest), tarballSha256: sha256(tarball),
  });
}

// Give the client fixed filenames in a fresh directory. Verification
// needs the user's local Bitcoin Core configuration.
function runOts(cwd, args) {
  const { PATH, HOME } = process.env;
  const result = spawnSync('ots', args, {
    cwd, encoding: 'utf8', timeout: 60_000, killSignal: 'SIGKILL', maxBuffer: 1024 * 1024,
    env: { PATH, HOME, TZ: 'UTC', PYTHONSAFEPATH: '1', PYTHONNOUSERSITE: '1' },
  });
  if (result.error) throw result.error;
  return result;
}

export function timestamp(argv, client = runOts) {
  const [action, tag, commit, directory, consent] = argv;
  const verify = action === 'verify';
  const readOnly = verify && argv.length === 4;
  const online = ['stamp', 'upgrade'].includes(action) && argv.length === 5 && consent === '--allow-calendars';
  if ((!readOnly && !online) || !isValidTag(tag) || !isValidCommit(commit) || !directory) throw new Error(USAGE);
  const dir = resolve(directory);
  const statement = statementFor(dir, tag, commit);
  const digest = sha256(statement);
  if (online) {
    for (const name of action === 'stamp' ? [PENDING, PROOF] : [PROOF]) {
      if (lstatSync(join(dir, name), { throwIfNoEntry: false })) throw new Error('Refusing to replace ' + name);
    }
  }

  // Upgrade only a private copy. Hard-link the completed file into place
  // atomically, without ever replacing a receipt or an existing release asset.
  const work = mkdtempSync(join(verify ? tmpdir() : dir, '.keymaker-ots-'));
  try {
    writeFileSync(join(work, STATEMENT), statement, { flag: 'wx' });
    const proof = join(work, PROOF);
    const local = ['--no-cache', '--no-default-whitelist'];
    function ots(args, failure) {
      const result = client(work, args);
      if (result.status !== 0) throw new Error(failure);
      return result;
    }
    function checkDigest() {
      readAsset(work, PROOF, MAX_PROOF);
      // "info" parses the detached file and checks EOF. Pin the file hash
      // algorithm before allowing an upgrade or asking Core about a block.
      const { stdout } = ots([...local, 'info', PROOF], 'Unreadable timestamp');
      if (stdout.split(/\r?\n/, 1)[0] !== 'File sha256 hash: ' + digest) {
        throw new Error('Expected a SHA-256 timestamp for this exact release statement');
      }
    }

    if (action === 'stamp') {
      ots(['--no-cache', '--no-bitcoin', 'stamp', STATEMENT], 'Calendar submission failed');
      checkDigest();
      linkSync(proof, join(dir, PENDING));
      return 'PENDING ' + PENDING + ' for ' + digest + '. Keep locally until upgrade succeeds.';
    }

    writeFileSync(proof, readAsset(dir, verify ? PROOF : PENDING, MAX_PROOF), { flag: 'wx' });
    checkDigest();
    if (!verify) {
      ots(['--no-cache', '--no-bitcoin', 'upgrade', PROOF],
        'No completed proof obtained. Keep the original receipt and retry later.');
      checkDigest();
    }

    // A completed calendar path can still claim a false block. Require the
    // client's independent header check, with cache and calendar lookups off.
    const { stderr } = ots([...local, 'verify', '-f', STATEMENT, PROOF],
      'Timestamp unverified. Check the proof and your synced local Bitcoin Core node.');
    const block = /^Success! Bitcoin block (\d+) attests existence as of (\d{4}-\d\d-\d\d) UTC$/m.exec(stderr);
    if (!block) throw new Error('Missing Bitcoin verification result from ots');
    if (!verify) linkSync(proof, join(dir, PROOF));
    return 'Verified timestamp for ' + digest + ' at Bitcoin block ' + block[1] +
      ' (' + block[2] + ' UTC). Verify the release signature separately.';
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    console.log(timestamp(process.argv.slice(2)));
  } catch (error) {
    console.error('release-timestamp: ' + error.message);
    process.exitCode = error.message === USAGE ? 2 : 1;
  }
}
