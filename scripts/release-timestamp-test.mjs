// No network or Bitcoin node. Simulate only the client process boundary.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { timestamp } from './release-timestamp.mjs';

const tag = 'v9.9.7';
const commit = '7'.repeat(40);
const name = 'keymaker-' + tag + '.tar.gz';
const source = file => join(import.meta.dirname, 'fixtures', 'pq', file);
const expected = readFileSync(source('release-v9.9.7.statement'));
const digest = createHash('sha256').update(expected).digest('hex');
const statement = 'RELEASE-STATEMENT';
const pending = 'RELEASE-STATEMENT.pending.ots';
const proof = 'RELEASE-STATEMENT.ots';
const allow = '--allow-calendars';
const local = ['--no-cache', '--no-default-whitelist'];
const success = 'Success! Bitcoin block 123 attests existence as of 2026-01-01 UTC\n';

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'keymaker-rehearsal-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = file => join(dir, file);
  copyFileSync(source(name), path(name));
  copyFileSync(source('release-v9.9.7-SHA256SUMS.txt'), path('SHA256SUMS'));
  const calls = [];
  function client(work, args) {
    assert.notEqual(work, dir);
    assert.deepEqual(readFileSync(join(work, statement)), expected);
    const file = join(work, proof);
    const action = args[2];
    calls.push(action);
    switch (action) {
      case 'stamp':
        assert.deepEqual(args, ['--no-cache', '--no-bitcoin', 'stamp', statement]);
        writeFileSync(file, 'waiting');
        return { status: 0 };
      case 'info':
        assert.deepEqual(args, [...local, 'info', proof]);
        return { status: 0, stdout: 'File sha256 hash: ' + digest + '\n' };
      case 'upgrade':
        assert.deepEqual(args, ['--no-cache', '--no-bitcoin', 'upgrade', proof]);
        assert.equal(readFileSync(file, 'utf8'), 'waiting');
        writeFileSync(file, 'complete');
        return { status: 0 };
      case 'verify':
        assert.deepEqual(args, [...local, 'verify', '-f', statement, proof]);
        return { status: readFileSync(file, 'utf8') === 'complete' ? 0 : 1, stderr: success };
      default:
        assert.fail('unexpected client command');
    }
  }
  const run = (action, runner = client) =>
    timestamp([action, tag, commit, dir, ...(action === 'verify' ? [] : [allow])], runner);
  return { path, dir, run, client, calls };
}

test('one statement covers the published archive and manifest, from receipt through read-only verify', t => {
  const { path, dir, run, calls } = fixture(t);
  assert.match(run('stamp'), /^PENDING /);
  assert.equal(existsSync(path(proof)), false);
  assert.match(run('upgrade'), /Verified timestamp.*block 123/);
  assert.equal(readFileSync(path(pending), 'utf8'), 'waiting');
  assert.equal(readFileSync(path(proof), 'utf8'), 'complete');
  assert.match(run('verify'), /signature separately/);
  assert.deepEqual(calls, ['stamp', 'info', 'info', 'upgrade', 'info', 'verify', 'info', 'verify']);
  assert.deepEqual(readdirSync(dir).sort(), ['SHA256SUMS', name, pending, proof].sort());
  assert.throws(() => run('stamp'), /Refusing/);
  assert.throws(() => run('upgrade'), /Refusing/);
  assert.equal(calls.length, 8);
});

test('calendar opt-in, strict release identity and argument count are mandatory', t => {
  const { dir, client, calls } = fixture(t);
  for (const args of [
    ['stamp', tag, commit, dir], ['upgrade', tag, commit, dir],
    ['verify', tag, commit, dir, allow], ['other', tag, commit, dir, allow],
    ['stamp', '../v9.9.7', commit, dir, allow], ['stamp', tag, 'abcd', dir, allow],
    ['stamp', tag, commit, dir, allow, '--btc-wallet'],
  ]) assert.throws(() => timestamp(args, client), /usage/);
  assert.deepEqual(calls, []);
});

test('wrong tag, changed archive and changed manifest fail before the client runs', t => {
  const { dir, path, run, client, calls } = fixture(t);
  copyFileSync(path(name), path('keymaker-v9.9.6.tar.gz'));
  assert.throws(() => timestamp(['stamp', 'v9.9.6', commit, dir, allow], client), /top directory/);
  writeFileSync(path(name), 'damaged');
  assert.throws(() => run('stamp'), /gzip/);
  copyFileSync(source(name), path(name));
  writeFileSync(path('SHA256SUMS'), 'a'.repeat(64) + '  index.html\n');
  assert.throws(() => run('stamp'), /not the given/);
  assert.deepEqual(calls, []);
});

test('refuse an unrelated receipt before contacting calendars and recheck upgraded bytes', t => {
  const { path, run, client } = fixture(t);
  run('stamp');
  for (const failAt of [1, 2]) {
    let reads = 0;
    assert.throws(() => run('upgrade', (work, args) => {
      const result = client(work, args);
      if (args[2] === 'info' && ++reads === failAt) result.stdout = 'File sha256 hash: ' + '0'.repeat(64);
      return result;
    }), /exact release/);
    assert.equal(reads, failAt);
    assert.equal(existsSync(path(proof)), false);
  }
});

test('an incomplete upgrade, failed block check or missing verification result cannot promote a proof', t => {
  const { path, run, client } = fixture(t);
  run('stamp');
  for (const [stage, result] of [
    ['upgrade', { status: 1 }], ['verify', { status: 1, stderr: success }],
    ['verify', { status: null }], ['verify', { status: 0, stderr: 'Timestamp complete' }],
  ]) {
    assert.throws(() => run('upgrade', (work, args) => args[2] === stage ? result : client(work, args)),
      /No completed|unverified|Missing Bitcoin/);
    assert.equal(existsSync(path(proof)), false);
    assert.equal(readFileSync(path(pending), 'utf8'), 'waiting');
  }
  copyFileSync(path(pending), path(proof));
  assert.throws(() => run('verify'), /unverified/);
});

test('invalid or oversized proofs, failed submissions and linked inputs fail closed', t => {
  const { path, run, client, calls } = fixture(t);
  assert.throws(() => run('stamp', () => ({ status: 1 })), /submission failed/);
  assert.throws(() => run('stamp', (work, args) =>
    args[2] === 'info' ? { status: 1 } : client(work, args)), /Unreadable/);
  assert.equal(existsSync(path(pending)), false);
  symlinkSync(path('SHA256SUMS'), path(pending));
  assert.throws(() => run('upgrade'), /ELOOP/);
  writeFileSync(path(proof), Buffer.alloc(256 * 1024 + 1));
  assert.throws(() => run('verify'), /size or type/);
  assert.deepEqual(calls, ['stamp']);
});

test('refuse another algorithm even if the reported digest text matches', t => {
  const { run, client } = fixture(t);
  assert.throws(() => run('stamp', (work, args) => {
    const result = client(work, args);
    if (args[2] === 'info') result.stdout = 'File sha3 hash: ' + digest;
    return result;
  }), /SHA-256/);
});

test('a second writer cannot be clobbered after preflight', t => {
  const { path, run, client } = fixture(t);
  assert.throws(() => run('stamp', (work, args) => {
    if (args[2] === 'info') writeFileSync(path(pending), 'other');
    return client(work, args);
  }), /EEXIST/);
  assert.equal(readFileSync(path(pending), 'utf8'), 'other');
});
