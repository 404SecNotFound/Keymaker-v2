#!/usr/bin/env node
/**
 * The README's "downloaded and verified" recipe serves the app, not a listing.
 *
 * release.yml packs the site as `keymaker-<tag>/...` inside the tarball. The
 * README told the reader to extract that into `keymaker-local/Keymaker-v2`
 * without stripping the top directory, so the app landed one level too deep
 * and `http://localhost:8000/Keymaker-v2/` showed a directory listing.
 *
 * This gate packs a stand-in site the way release.yml's Package step does,
 * runs the README's own extraction lines against it, and requires
 * `index.html` at the path the README then tells the reader to open. It also
 * requires the Package step to still use the layout the stand-in copies, so a
 * change to the archive cannot leave this gate testing a layout nobody ships.
 */
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, existsSync, rmSync, symlinkSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const TAG = 'v0.0.0-gate';

let failures = 0;
function check(name, ok, detail) {
  if (ok) console.log(`  ok   ${name}`);
  else {
    failures++;
    console.error(`  FAIL ${name}${detail ? `\n       ${detail}` : ''}`);
  }
}

// ---- 1. The archive layout this gate copies is still the shipped one ----

const workflow = readFileSync(join(ROOT, '.github', 'workflows', 'release.yml'), 'utf8');
check(
  'release.yml still packs the site under keymaker-<tag>/',
  workflow.includes('cp -r out "keymaker-$TAG"') &&
    /-cf - "keymaker-\$TAG" \| gzip -n -9 > "keymaker-\$TAG\.tar\.gz"/.test(workflow),
  'the Package step changed; update the stand-in archive below to match it'
);

// ---- 2. The README blocks, run as written ----
//
// Two blocks: the first unpacks and checks, the second serves the folder the
// first one checked. The second must not extract the archive again. It once
// did, with --strip-components=1, and an archive carrying a second top-level
// directory passed the hash check and then had its own index.html and sw.js
// served (REL-1 in the 2026-12-11 review).

const readme = readFileSync(join(ROOT, 'README.md'), 'utf8');
const allBlocks = [...readme.matchAll(/```bash\n([\s\S]*?)```/g)].map((m) => m[1]);
const unpackIdx = allBlocks.map((b, i) => (b.includes('keymaker-<tag>.tar.gz') ? i : -1)).filter((i) => i >= 0);
check('README.md has exactly one block that unpacks the tarball', unpackIdx.length === 1, `found ${unpackIdx.length}`);

const commands = (b) => b.split('\n').filter((l) => l.trim() && !l.trim().startsWith('#'));

if (unpackIdx.length === 1) {
  const unpack = allBlocks[unpackIdx[0]];
  const serveBlock = allBlocks[unpackIdx[0] + 1] ?? '';
  const serveLines = commands(serveBlock);
  const serve = serveLines.filter((l) => l.includes('http.server'));
  const move = serveLines.filter((l) => !l.includes('http.server'));
  check('the next block serves the checked folder', serve.length === 1, serveBlock);
  check('the serving block does not extract the archive again', !/\btar\b/.test(serveBlock), serveBlock);
  check('the unpacking block runs sha256sum -c', /sha256sum -c/.test(unpack));

  const url = /http:\/\/localhost:\d+(\/\S*)/.exec(serveBlock);
  check('the recipe names the URL to open', url !== null);

  // Run separately, as a reader does: the second block only after the first
  // succeeded. Run as one script, a failing test inside the first block's &&
  // chain does not stop `bash -e`, and the serving lines would run anyway.
  const unpackScript = commands(unpack).join('\n').replaceAll('<tag>', TAG);
  const moveScript = move.join('\n').replaceAll('<tag>', TAG);

  // Packs a stand-in site as release.yml does, then lets `tamper` change the
  // working tree before the archive is written. Returns the run's outcome.
  function run(tamper) {
    const work = mkdtempSync(join(tmpdir(), 'keymaker-readme-'));
    try {
      const site = join(work, 'src', `keymaker-${TAG}`);
      mkdirSync(join(site, '_next'), { recursive: true });
      writeFileSync(join(site, 'index.html'), '<!doctype html><title>Keymaker</title>');
      writeFileSync(join(site, 'sw.js'), '// genuine');
      writeFileSync(join(site, '_next', 'chunk.js'), '');
      writeFileSync(join(site, '.nojekyll'), '');
      const sums = execFileSync('sha256sum', ['index.html', 'sw.js', '_next/chunk.js'], { cwd: site });
      writeFileSync(join(site, 'SHA256SUMS'), sums);
      writeFileSync(join(site, 'SHA256SUMS.sigstore'), '{}');
      const members = tamper?.(join(work, 'src')) ?? [`keymaker-${TAG}`];
      execFileSync('tar', ['-czf', join(work, `keymaker-${TAG}.tar.gz`), ...members], { cwd: join(work, 'src') });
      rmSync(join(work, 'src'), { recursive: true });
      let ok = true;
      let detail = '';
      try {
        execFileSync('bash', ['-c', unpackScript], { cwd: work, stdio: 'pipe' });
        execFileSync('bash', ['-euo', 'pipefail', '-c', moveScript], {
          cwd: join(work, 'keymaker-local', `keymaker-${TAG}`),
          stdio: 'pipe',
        });
      } catch (e) {
        ok = false;
        detail = String(e.stderr || e.message);
      }
      const served = url ? join(work, 'keymaker-local', url[1]) : null;
      const read = (f) => (served && existsSync(join(served, f)) ? readFileSync(join(served, f), 'utf8') : null);
      return { ok, detail, served, read, local: join(work, 'keymaker-local') };
    } finally {
      // The caller reads the served files first, then calls done().
      run.last = work;
    }
  }
  const done = () => rmSync(run.last, { recursive: true, force: true });

  // The genuine archive.
  {
    const r = run();
    check('the genuine archive passes every line', r.ok, r.detail);
    if (r.ok && url) {
      check(`index.html is at the path the recipe opens (${url[1]})`, r.read('index.html') !== null,
        'the app is not where the URL points, so the reader sees a directory listing');
      check('the assets sit beside it', existsSync(join(r.served, '_next', 'chunk.js')));
    }
    done();
  }

  // Hostile archives. Each must stop the chain, and nothing the attacker wrote
  // may end up where the URL points.
  const hostile = [
    ['a second top-level directory after the genuine one', (src) => {
      mkdirSync(join(src, '.cache'));
      writeFileSync(join(src, '.cache', 'index.html'), 'ATTACKER');
      writeFileSync(join(src, '.cache', 'sw.js'), 'ATTACKER');
      return [`keymaker-${TAG}`, '.cache'];
    }],
    ['a second top-level directory before the genuine one', (src) => {
      mkdirSync(join(src, 'aaa'));
      writeFileSync(join(src, 'aaa', 'index.html'), 'ATTACKER');
      return ['aaa', `keymaker-${TAG}`];
    }],
    ['a file at the top level', (src) => {
      writeFileSync(join(src, 'index.html'), 'ATTACKER');
      return [`keymaker-${TAG}`, 'index.html'];
    }],
    ['an unlisted file inside the folder', (src) => {
      writeFileSync(join(src, `keymaker-${TAG}`, 'extra.html'), 'ATTACKER');
      return [`keymaker-${TAG}`];
    }],
    ['a symbolic link inside the folder', (src) => {
      symlinkSync('/etc', join(src, `keymaker-${TAG}`, 'etc'));
      return [`keymaker-${TAG}`];
    }],
    ['a listed file whose bytes changed', (src) => {
      writeFileSync(join(src, `keymaker-${TAG}`, 'sw.js'), 'ATTACKER');
      return [`keymaker-${TAG}`];
    }],
  ];
  for (const [name, tamper] of hostile) {
    const r = run(tamper);
    const leaked = r.read('index.html') === 'ATTACKER' || r.read('sw.js') === 'ATTACKER';
    check(`refuses ${name}`, !r.ok && r.read('index.html') === null && !leaked,
      r.ok ? 'the chain completed' : 'the served path exists');
    done();
  }
}

console.log();
if (failures > 0) {
  console.error(`${failures} check(s) failed.`);
  process.exit(1);
}
console.log('All checks passed: the README local-serving recipe serves the app.');
