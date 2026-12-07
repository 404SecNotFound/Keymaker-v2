#!/usr/bin/env node
/**
 * The gate on scripts/release-tarball.mjs, the tarball half of step 8 of
 * docs/PQ-RELEASE-SIGNATURE.md section 11.4.
 *
 * The reader has to refuse an archive it cannot classify, so most of this file
 * is refusals, and each one asserts the error class and a fragment of the
 * message that names the reason. Without the fragment, one refusal can mask
 * another: a tarball that is refused for a bad checksum would also "pass" a
 * test meant for a symbolic link.
 *
 * Every refused archive is made from the same good release with one change, so
 * the reason it is refused is the change. The good release is shown to be
 * accepted first, and so is one made by the real GNU tar with the exact flags
 * release.yml uses (skipped, with a line saying so, where that tar is not
 * available).
 *
 * The signature half is in scripts/verify-pq-signature-test.mjs, which signs a
 * statement over a genuine manifest and a swapped tarball and requires the
 * verifier to refuse it.
 */
import { spawnSync } from 'node:child_process';
import { chmodSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { runCli } from './check-release-tarball.mjs';
import {
  MAX_BUNDLE_BYTES,
  MAX_DECOMPRESSED_BYTES,
  MAX_MEMBERS,
  MAX_NAME_BYTES,
  NEVER_LISTED,
  TarballError,
  checkReleaseTarball,
  gunzipStrict,
  parseManifestStrict,
  readTar,
} from './release-tarball.mjs';
import {
  BUNDLE_BYTES,
  gz,
  makeTar,
  manifestOf,
  packRelease,
  releaseFiles,
  sha256,
  tarDir,
  tarHeader,
  tarMember,
} from './release-tarball-testkit.mjs';

let failures = 0;
let skips = 0;
function check(name, ok, detail) {
  if (ok) {
    console.log(`  ok   ${name}`);
  } else {
    failures++;
    console.log(`  FAIL ${name}${detail ? `\n         ${detail}` : ''}`);
  }
}

const TAG = 'v9.9.9';
const ROOT = `keymaker-${TAG}`;
const FILES = releaseFiles();
const MANIFEST = manifestOf(FILES);

/** Run `fn`, returning what it threw (or null). Anything but a TarballError is a bug in the test. */
function thrownBy(fn) {
  try {
    fn();
    return null;
  } catch (error) {
    return error;
  }
}

/**
 * What `fn` returns, or the error it threw. A positive control that calls the
 * reader unguarded would crash the whole file with a traceback if the reader
 * started refusing a genuine release, and the failure would not name the check.
 */
function ran(fn) {
  try {
    return fn();
  } catch (error) {
    return error;
  }
}

/** The binding check of a packed release against `manifest`, with the good defaults. */
const bind = (tarball, extra = {}) =>
  checkReleaseTarball({ tarball, manifest: MANIFEST, tag: TAG, sigstoreBundle: BUNDLE_BYTES, ...extra });

function refuses(name, fn, fragment) {
  const error = thrownBy(fn);
  check(
    name,
    error instanceof TarballError && error.message.includes(fragment),
    `want a TarballError containing ${JSON.stringify(fragment)}, got ${error === null ? 'no error' : `${error.constructor.name}: ${error.message}`}`
  );
}

// ---- Controls: the good release is accepted ----

console.log('Good releases are accepted\n');

const good = packRelease();
check('the good release is accepted and reports its file count', ran(() => bind(good)) === FILES.size, `got ${thrownBy(() => bind(good))}`);
check('it holds a name over 100 bytes, so the GNU long-name path is exercised', [...FILES.keys()].some((n) => `${ROOT}/${n}`.length > 100));
check('accepted with no Sigstore bundle given (the --no-sigstore case)', ran(() => bind(good, { sigstoreBundle: null })) === FILES.size);
check('accepted without the optional SHA256SUMS.sigstore member', ran(() => bind(packRelease({ bundle: null }))) === FILES.size);
check('accepted without the optional .nojekyll member', ran(() => bind(packRelease({ nojekyll: null }))) === FILES.size);
check('accepted with no directory entries', ran(() => bind(packRelease({ dirs: false }))) === FILES.size);
check('accepted without the 10 KiB record padding', ran(() => bind(packRelease({ record: false }))) === FILES.size);
check(
  'a different SHA256SUMS.sigstore is not compared when no bundle was given',
  ran(() => bind(packRelease({ bundle: Buffer.from('other') }), { sigstoreBundle: null })) === FILES.size
);

// A member written in POSIX ustar form, with a prefix field, is joined and read.
{
  const withDir = new Map(FILES).set('dir/f.js', Buffer.from('x\n'));
  const member = tarMember('f.js', Buffer.from('x\n'), { magic: 'posix', prefix: `${ROOT}/dir` });
  const tarball = packRelease({ files: withDir, omit: ['dir/f.js'], raw: [member] });
  check('a ustar member whose name is split across prefix and name is read as one path', ran(() => bind(tarball, { manifest: manifestOf(withDir) })) === withDir.size);
}

// The real thing: GNU tar with the flags of release.yml's Package step. This
// is the check that matters most: a reader that refuses every genuine release
// is a failed fix, so what the workflow writes must be accepted, and then the
// same tree with one hostile change must not.
{
  const gnu = spawnSync('tar', ['--version'], { encoding: 'utf8' });
  const gzip = spawnSync('gzip', ['--version'], { encoding: 'utf8' });
  if (gnu.status === 0 && /GNU tar/.test(gnu.stdout) && gzip.status === 0) {
    const dir = mkdtempSync(join(tmpdir(), 'release-tarball-'));
    const top = join(dir, ROOT);
    const place = (name, data = '') => {
      mkdirSync(join(top, ...name.split('/').slice(0, -1)), { recursive: true });
      writeFileSync(join(top, name), data);
    };
    // Modes are set outright, so the result does not depend on this machine's umask.
    const setModes = (fileMode, dirMode, at = top) => {
      for (const entry of readdirSync(at, { withFileTypes: true })) {
        const path = join(at, entry.name);
        if (entry.isDirectory()) {
          setModes(fileMode, dirMode, path);
          chmodSync(path, dirMode);
        } else if (entry.isFile()) {
          chmodSync(path, fileMode);
        }
      }
      chmodSync(at, dirMode);
    };
    let serial = 0;
    // The flags are read out of the workflow, so this is the Package step and
    // not a copy of it that could drift.
    const workflowText = readFileSync(new URL('../.github/workflows/release.yml', import.meta.url), 'utf8');
    const flagsMatch = /\btar ([^|]*?)\s*\\?\s*-cf - "keymaker-\$TAG"/.exec(workflowText);
    const PACKAGE_FLAGS = flagsMatch === null ? '' : flagsMatch[1].replace(/\\\n/g, ' ').replace(/\s+/g, ' ').trim();
    check('the tar flags were found in the Package step of release.yml', PACKAGE_FLAGS.startsWith('--sort=name'), PACKAGE_FLAGS);
    check(
      'and they pin the order, the owner, the time, the group and other write bits and the header format',
      ['--sort=name', '--owner=0', '--group=0', '--numeric-owner', "--mtime='UTC 1970-01-01'", '--mode=go-w', '--format=gnu'].every((f) =>
        PACKAGE_FLAGS.split(' ').includes(f) || PACKAGE_FLAGS.includes(f)
      ),
      PACKAGE_FLAGS
    );
    // What the workflow packed before --mode=go-w and --format=gnu were added.
    const BEFORE_FLAGS = PACKAGE_FLAGS.replace(' --mode=go-w', '').replace(' --format=gnu', '');
    const pack = (flags = PACKAGE_FLAGS) => {
      const out = `real-${serial++}.tar.gz`;
      const run = spawnSync('sh', ['-c', `tar ${flags} -cf - ${ROOT} | gzip -n -9 > ${out}`], { cwd: dir, encoding: 'utf8' });
      if (run.status !== 0) throw new Error(`tar failed: ${run.stderr}`);
      return readFileSync(join(dir, out));
    };
    const caseSensitive = () => {
      writeFileSync(join(dir, 'probe-a'), '');
      writeFileSync(join(dir, 'PROBE-A'), '');
      const both = readdirSync(dir).filter((n) => n.toLowerCase() === 'probe-a').length === 2;
      rmSync(join(dir, 'probe-a'), { force: true });
      rmSync(join(dir, 'PROBE-A'), { force: true });
      return both;
    };
    try {
      for (const [name, data] of FILES) place(name, data);
      place('SHA256SUMS', MANIFEST);
      place('SHA256SUMS.sigstore', BUNDLE_BYTES);
      place('.nojekyll', '');
      setModes(0o644, 0o755);

      const real = pack();
      const error = thrownBy(() => bind(real));
      check('GNU tar and gzip packed the release with the flags of release.yml, and it is accepted', error === null, String(error));
      check("and it is not byte-identical to the builder's, so the two writers are independent", sha256(real) !== sha256(good));
      check(
        'the real tarball carries the fields the reader pins: uid, gid, mtime 0, no names, no device numbers',
        (() => {
          const raw = gunzipStrict(real);
          for (let at = 0; at + 512 <= raw.length; ) {
            const header = raw.subarray(at, at + 512);
            if (header.every((b) => b === 0)) return true;
            const field = (from, to) => header.toString('latin1', from, to);
            if (field(108, 116) !== '0000000\0' || field(116, 124) !== '0000000\0' || field(136, 148) !== '00000000000\0') return false;
            if (!header.subarray(265, 345).every((b) => b === 0)) return false;
            at += 512 + Math.ceil(parseInt(field(124, 136), 8) / 512) * 512;
          }
          return false;
        })()
      );

      // Modes. The workflow does not fix them, so what is bound is only what can hurt.
      chmodSync(join(top, 'index.html'), 0o755);
      chmodSync(join(top, 'licenses', 'NOTICE.txt'), 0o600);
      chmodSync(join(top, 'licenses'), 0o700);
      const spread = thrownBy(() => bind(pack()));
      check('a release with some executable, private and read-only modes is accepted (those are not bound)', spread === null, String(spread));
      // Under umask 022 the two added flags change no byte of the tarball.
      setModes(0o644, 0o755);
      check(
        'under umask 022 the Package step writes the same bytes with and without --mode=go-w --format=gnu',
        sha256(pack()) === sha256(pack(BEFORE_FLAGS)),
        'the tarballs differ'
      );
      // Under umask 002 the files are 664 and the directories 775. Without the
      // flags the reader refuses that, so the flags are what keeps a genuine
      // release from being refused; with them the tarball is the 022 one.
      setModes(0o664, 0o775);
      refuses(
        'a release packed under umask 002 (files 664, directories 775) with the flags the workflow had before is refused for its group-write bit',
        () => bind(pack(BEFORE_FLAGS)),
        'writable by its group'
      );
      const repaired = thrownBy(() => bind(pack()));
      check('the same umask-002 tree packed with the flags of the Package step is accepted', repaired === null, String(repaired));
      const same002 = sha256(pack());
      setModes(0o644, 0o755);
      check('and it is byte for byte the tarball that umask 022 gives', same002 === sha256(pack()), 'the tarballs differ');

      // Each of these is the same genuine tree with one thing added, and the
      // thing is something an unpack would turn into more than the manifest lists.
      const hostile = (name, change, undo, fragment) => {
        change();
        try {
          refuses(`real tar: ${name}`, () => bind(pack()), fragment);
        } finally {
          undo();
        }
      };
      hostile('an unlisted empty directory', () => mkdirSync(join(top, 'empty')), () => rmSync(join(top, 'empty'), { recursive: true }), 'lies above no file');
      hostile('a symbolic link', () => symlinkSync('index.html', join(top, 'link')), () => rmSync(join(top, 'link')), 'only regular files and directories');
      hostile(
        'a hard link',
        () => linkSync(join(top, 'index.html'), join(top, 'hard')),
        () => rmSync(join(top, 'hard')),
        'only regular files and directories'
      );
      hostile(
        'a set-user-ID file',
        () => chmodSync(join(top, 'index.html'), 0o4755),
        () => chmodSync(join(top, 'index.html'), 0o644),
        'above the permission bits'
      );
      hostile('a file with one byte changed', () => place('index.html', 'changed\n'), () => place('index.html', FILES.get('index.html')), '1 changed');
      if (caseSensitive()) {
        hostile('a file whose name differs from a listed one only in case', () => place('INDEX.HTML', 'x'), () => rmSync(join(top, 'INDEX.HTML')), 'one name once case and Unicode form are ignored');
        hostile(
          'a directory whose name differs from a listed one only in case',
          () => place('LICENSES/NOTICE.txt', 'notices\n'),
          () => rmSync(join(top, 'LICENSES'), { recursive: true }),
          'one name once case and Unicode form are ignored'
        );
      } else {
        skips++;
        console.log('  SKIP real tar: the case-collision archives (this file system is case-insensitive)');
      }
      hostile('a name with a trailing dot', () => place('x.', 'x'), () => rmSync(join(top, 'x.')), 'ending in a dot or a space');
      hostile(
        'a name in decomposed Unicode form (NFD)',
        () => place('café.html', 'x'),
        () => rmSync(join(top, 'café.html')),
        'not in Unicode normalisation form C'
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  } else {
    skips++;
    console.log('  SKIP the GNU tar round trip (no GNU tar and gzip on this machine)');
  }
}

// ---- The Package step of release.yml, run as written ----
//
// `next build` leaves an empty directory under out/_next/, and the reader
// refuses one. Whether a genuine release carries it into the tarball therefore
// has to be decided by the Package step, and not by what the artifact transfer
// between the build job and the sign job happens to drop. This runs the step's
// own text, read out of the workflow, on a copy of a release tree that does
// have empty directories, and requires the same tarball as for a tree that does
// not. What upload-artifact and download-artifact do is not tested here.

console.log('\nThe Package step of release.yml, run as written\n');

{
  const gnu = spawnSync('tar', ['--version'], { encoding: 'utf8' });
  const findOk = spawnSync('find', ['--version'], { encoding: 'utf8' });
  const bash = spawnSync('bash', ['--version'], { encoding: 'utf8' });
  if (gnu.status === 0 && /GNU tar/.test(gnu.stdout) && findOk.status === 0 && bash.status === 0) {
    const workflow = readFileSync(new URL('../.github/workflows/release.yml', import.meta.url), 'utf8').split('\n');
    // Only the steps of the `sign` job are read. A step of the same name in
    // another job is not the one that packs the release.
    const signStart = workflow.findIndex((line) => /^  sign:\s*$/.test(line));
    const signEndAt = workflow.findIndex((line, i) => i > signStart && /^  [A-Za-z0-9_-]+:\s*$/.test(line));
    const signEnd = signEndAt < 0 ? workflow.length : signEndAt;
    check('the sign job was found in release.yml', signStart >= 0 && signEnd > signStart);
    const stepsNamed = (name) => {
      const found = [];
      for (let i = signStart + 1; i < signEnd; i++) if (workflow[i].trim() === `- name: ${name}`) found.push(i);
      return found;
    };
    const stepAt = (name) => {
      const found = stepsNamed(name);
      return found.length === 1 ? found[0] : -1;
    };
    /** The `run:` script of the step `name` of the sign job, dedented, or null. */
    const stepScript = (name) => {
      const at = stepAt(name);
      if (at < 0) return null;
      const run = workflow.findIndex((line, i) => i > at && /^\s+run: \|\s*$/.test(line));
      if (run < 0) return null;
      const indent = workflow[run + 1].match(/^\s*/)[0].length;
      const body = [];
      for (let i = run + 1; i < workflow.length && (workflow[i] === '' || workflow[i].match(/^\s*/)[0].length >= indent); i++) {
        body.push(workflow[i].slice(indent));
      }
      return body.join('\n').trimEnd() + '\n';
    };
    /**
     * What the step is made of besides its script: the keys of the step, and
     * under `env:` its entries, as trimmed lines. A step is the lines from its
     * `- name:` to the next line indented no deeper than the dash.
     */
    const stepShape = (name) => {
      const at = stepAt(name);
      if (at < 0) return null;
      const dash = workflow[at].indexOf('-');
      const keyIndent = dash + 2;
      const keys = [];
      const env = [];
      let inEnv = false;
      for (let i = at + 1; i < workflow.length; i++) {
        const line = workflow[i];
        if (line.trim() === '') continue;
        const indent = line.match(/^\s*/)[0].length;
        if (indent <= dash) break;
        if (indent === keyIndent) {
          const key = /^([A-Za-z_-]+):/.exec(line.trim());
          keys.push(key === null ? line.trim() : key[1]);
          inEnv = key !== null && key[1] === 'env';
        } else if (indent > keyIndent && inEnv) {
          env.push(line.trim());
        }
      }
      return { keys: keys.sort().join(','), env: env.join(' | ') };
    };

    const PACKAGE = 'Package';
    const READER = 'The packaged archive must pass the tarball reader the verifier uses';
    const packageScript = stepScript(PACKAGE);
    const readerScript = stepScript(READER);
    check(
      'the sign job has exactly one Package step and one reader step',
      stepsNamed(PACKAGE).length === 1 && stepsNamed(READER).length === 1,
      `${stepsNamed(PACKAGE).length} and ${stepsNamed(READER).length}`
    );
    for (const name of [PACKAGE, READER]) {
      const shape = stepShape(name);
      check(
        `the step "${name}" is its env TAG and its run, with no if, continue-on-error, shell or other key`,
        shape !== null && shape.keys === 'env,run' && shape.env === 'TAG: ${{ github.ref_name }}',
        JSON.stringify(shape)
      );
    }
    check('the Package step was found in release.yml', packageScript !== null && packageScript.includes('tar --sort=name'));
    check('and the reader step was found, after it', readerScript !== null && stepAt(READER) > stepAt(PACKAGE) && stepAt(PACKAGE) > 0, 'missing or out of order');
    check(
      'the reader step runs scripts/check-release-tarball.mjs on the packed tarball, the manifest and the bundle',
      readerScript !== null &&
        /node scripts\/check-release-tarball\.mjs\b/.test(readerScript) &&
        ['--tag "$TAG"', '--tarball "keymaker-$TAG.tar.gz"', '--manifest out/SHA256SUMS', '--sigstore-bundle out/SHA256SUMS.sigstore'].every((a) =>
          readerScript.includes(a)
        ),
      String(readerScript)
    );
    check(
      'the Package step deletes empty directories from the copy, after the copy and before tar',
      packageScript !== null &&
        packageScript.indexOf('cp -r out "keymaker-$TAG"') >= 0 &&
        packageScript.indexOf('cp -r out "keymaker-$TAG"') < packageScript.indexOf('find "keymaker-$TAG" -type d -empty -delete') &&
        packageScript.indexOf('find "keymaker-$TAG" -type d -empty -delete') < packageScript.indexOf('tar '),
      String(packageScript)
    );

    // Without the line: the step as it stood before.
    const unfixed = packageScript === null ? null : packageScript.replace(/^find "keymaker-\$TAG" -type d -empty -delete\n/m, '');
    check('the control removes exactly the find line from the step', unfixed !== null && unfixed !== packageScript && !unfixed.includes('find '));

    const work = mkdtempSync(join(tmpdir(), 'release-package-'));
    try {
      // A release tree: `out/` as the sign job holds it, with or without the
      // empty directories `next build` leaves (the build-id one, and a nested
      // chain, which is the case that needs the deletion to be depth-first).
      const emptyDirs = ['_next/0123456789abcdef0123456789abcdef01234567', 'verify/a/b/c'];
      const makeOut = (name, withEmpty) => {
        const base = join(work, name);
        const out = join(base, 'out');
        for (const [file, data] of FILES) {
          mkdirSync(join(out, ...file.split('/').slice(0, -1)), { recursive: true });
          writeFileSync(join(out, file), data);
        }
        writeFileSync(join(out, 'SHA256SUMS'), MANIFEST);
        writeFileSync(join(out, 'SHA256SUMS.sigstore'), BUNDLE_BYTES);
        writeFileSync(join(out, '.nojekyll'), '');
        if (withEmpty) for (const dir of emptyDirs) mkdirSync(join(out, dir), { recursive: true });
        const setModes = (at) => {
          for (const entry of readdirSync(at, { withFileTypes: true })) {
            if (entry.isDirectory()) setModes(join(at, entry.name));
            else chmodSync(join(at, entry.name), 0o644);
          }
          chmodSync(at, 0o755);
        };
        setModes(out);
        return base;
      };
      const countEmpty = (base) => spawnSync('find', ['out', '-type', 'd', '-empty'], { cwd: base, encoding: 'utf8' }).stdout.split('\n').filter(Boolean).length;
      const runStep = (script, base) =>
        spawnSync('bash', ['-c', script], { cwd: base, encoding: 'utf8', env: { ...process.env, TAG } });
      const tarballOf = (base) => readFileSync(join(base, `${ROOT}.tar.gz`));
      const bindPacked = (base) =>
        thrownBy(() => checkReleaseTarball({ tarball: tarballOf(base), manifest: MANIFEST, tag: TAG, sigstoreBundle: BUNDLE_BYTES }));

      const dropped = makeOut('dropped', false);
      const kept = makeOut('kept', true);
      const control = makeOut('control', true);
      check('the tree without empty directories has none, and the other two have them', countEmpty(dropped) === 0 && countEmpty(kept) >= 2 && countEmpty(control) >= 2);

      const ranDropped = runStep(packageScript, dropped);
      const ranKept = runStep(packageScript, kept);
      check('the Package step, as written, succeeds on both trees', ranDropped.status === 0 && ranKept.status === 0, `${ranDropped.stderr}${ranKept.stderr}`);
      check('and the tarball from the tree that still had empty directories is accepted by the reader', bindPacked(kept) === null, String(bindPacked(kept)));
      check(
        'and it is byte for byte the tarball from the tree whose empty directories were already dropped',
        sha256(tarballOf(kept)) === sha256(tarballOf(dropped)),
        `${sha256(tarballOf(kept))} against ${sha256(tarballOf(dropped))}`
      );
      check('the step leaves out/ as it was, empty directories included', countEmpty(kept) >= 2);

      // The step compared with the one before it, and not only with itself: the
      // Package step as it stood before the find line, pinned here, run on the
      // tree whose empty directories were already dropped. A change to the
      // step that alters the bytes of a release, whatever it is, shows here.
      const PREVIOUS =
        'set -euo pipefail\ncp -r out "keymaker-$TAG"\n' +
        'tar --sort=name --owner=0 --group=0 --numeric-owner \\\n' +
        "    --mtime='UTC 1970-01-01' --mode=go-w --format=gnu \\\n" +
        '    -cf - "keymaker-$TAG" | gzip -n -9 > "keymaker-$TAG.tar.gz"\n';
      const previous = makeOut('previous', false);
      const ranPrevious = runStep(PREVIOUS, previous);
      check('the previous Package step, pinned in this test, runs on the tree without empty directories', ranPrevious.status === 0, ranPrevious.stderr);
      check(
        'and the step as written gives that same tarball from the tree with them',
        sha256(tarballOf(kept)) === sha256(tarballOf(previous)),
        `${sha256(tarballOf(kept))} against ${sha256(tarballOf(previous))}`
      );
      const members = spawnSync('tar', ['-tzf', `${ROOT}.tar.gz`], { cwd: kept, encoding: 'utf8' })
        .stdout.split('\n')
        .filter((name) => name !== '' && !name.endsWith('/'))
        .map((name) => name.slice(ROOT.length + 1))
        .sort();
      const filesOfOut = spawnSync('find', ['out', '-type', 'f', '-printf', '%P\\n'], { cwd: kept, encoding: 'utf8' })
        .stdout.split('\n')
        .filter(Boolean)
        .sort();
      check(
        'and the tarball holds every regular file of out/ and nothing else (the empty .nojekyll and the bundle included)',
        filesOfOut.length > 0 && filesOfOut.includes('.nojekyll') && members.join('\n') === filesOfOut.join('\n'),
        `${members.length} members against ${filesOfOut.length} files`
      );

      // The negative control: the step without the line.
      const ranControl = runStep(unfixed, control);
      check('the Package step without the find line still runs on the tree with empty directories', ranControl.status === 0, ranControl.stderr);
      const refusedControl = bindPacked(control);
      check(
        'and its tarball is refused for the empty directory',
        refusedControl instanceof TarballError && refusedControl.message.includes('lies above no file'),
        String(refusedControl)
      );
      check('and it is not the tarball the step with the line writes', sha256(tarballOf(control)) !== sha256(tarballOf(dropped)));

      // The reader step, run as written, with the script path made absolute.
      const reader = (script) => script.replace('scripts/check-release-tarball.mjs', fileURLToPath(new URL('./check-release-tarball.mjs', import.meta.url)));
      check('the reader step names the script once, so the path can be made absolute for the test', readerScript !== null && reader(readerScript) !== readerScript);
      const readOk = runStep(reader(readerScript), kept);
      check('the reader step passes on the tarball the Package step wrote from the tree with empty directories', readOk.status === 0, `${readOk.stdout}${readOk.stderr}`);
      const readBad = runStep(reader(readerScript), control);
      check(
        'and it fails the step, naming the reason, on the tarball packed without the find line',
        readBad.status === 1 && readBad.stderr.includes('would be refused by the verifier') && readBad.stderr.includes('lies above no file'),
        `${readBad.status}: ${readBad.stderr}`
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  } else {
    skips++;
    console.log('  SKIP the Package step run (no GNU tar, find and bash on this machine)');
  }
}

// ---- The command line: scripts/check-release-tarball.mjs ----

console.log('\nThe command line the workflow runs\n');

{
  const dir = mkdtempSync(join(tmpdir(), 'release-cli-'));
  try {
    const cli = fileURLToPath(new URL('./check-release-tarball.mjs', import.meta.url));
    const write = (name, data) => {
      writeFileSync(join(dir, name), data);
      return join(dir, name);
    };
    const manifestPath = write('SHA256SUMS', MANIFEST);
    const bundlePath = write('SHA256SUMS.sigstore', BUNDLE_BYTES);
    const goodPath = write('good.tar.gz', good);
    const emptyDirPath = write('empty-dir.tar.gz', packRelease({ raw: [tarDir(`${ROOT}/empty`)] }));
    const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
    const full = (tarball, extra = []) => run('--tag', TAG, '--tarball', tarball, '--manifest', manifestPath, ...extra);

    const ok = full(goodPath, ['--sigstore-bundle', bundlePath]);
    check('a good release exits 0 and says how many files it matched', ok.status === 0 && ok.stdout.includes(`${FILES.size} listed files`), `${ok.status}: ${ok.stdout}${ok.stderr}`);
    check('the bundle is optional', full(goodPath).status === 0);
    const bad = full(emptyDirPath, ['--sigstore-bundle', bundlePath]);
    check(
      'a tarball with an empty directory exits 1 and names the directory on stderr',
      bad.status === 1 && bad.stderr.includes('would be refused by the verifier') && bad.stderr.includes('lies above no file') && bad.stdout === '',
      `${bad.status}: ${bad.stdout}${bad.stderr}`
    );
    const wrongBundle = write('other.sigstore', Buffer.from('{"other":true}'));
    const swapped = full(goodPath, ['--sigstore-bundle', wrongBundle]);
    check('a bundle that is not the packed one exits 1', swapped.status === 1 && swapped.stderr.includes('is not the given Sigstore bundle'), swapped.stderr);
    const wrongTag = run('--tag', 'v1.0.0', '--tarball', goodPath, '--manifest', manifestPath);
    check('a tag that does not name the top directory exits 1', wrongTag.status === 1 && wrongTag.stderr.includes('outside the top directory'), wrongTag.stderr);
    // The tag is the one the verifier accepts, and an option is given once.
    for (const tag of ['v2.4.0-rc.1', 'v01.0.0', '2.4.0', 'v2.4', 'v2.4.0+build', ' v2.4.0']) {
      const result = run('--tag', tag, '--tarball', goodPath, '--manifest', manifestPath);
      check(
        `the tag ${JSON.stringify(tag)} is a usage error naming the rule (exit 2), as the verifier would refuse it`,
        result.status === 2 && result.stderr.includes('--tag must be vX.Y.Z'),
        `${result.status}: ${result.stderr}`
      );
    }
    for (const [name, args] of [
      ['--tag', ['--tag', TAG, '--tag', TAG, '--tarball', goodPath, '--manifest', manifestPath]],
      ['--tarball', ['--tag', TAG, '--tarball', goodPath, '--tarball', goodPath, '--manifest', manifestPath]],
      ['--manifest', ['--tag', TAG, '--tarball', goodPath, '--manifest', manifestPath, '--manifest', manifestPath]],
      ['--sigstore-bundle', ['--tag', TAG, '--tarball', goodPath, '--manifest', manifestPath, '--sigstore-bundle', bundlePath, '--sigstore-bundle', bundlePath]],
    ]) {
      const result = run(...args);
      check(
        `${name} given twice, even with the same value, is a usage error (exit 2)`,
        result.status === 2 && result.stderr.includes(`${name} given more than once`),
        `${result.status}: ${result.stderr}`
      );
    }
    // A failure of the checker itself is not a verdict on the tarball, and not a stack trace.
    {
      const lines = [];
      const status = ran(() =>
        runCli(['--tag', TAG, '--tarball', goodPath, '--manifest', manifestPath], {
          check: () => {
            throw new TypeError('the reader fell over');
          },
          out: (line) => lines.push(`out ${line}`),
          err: (line) => lines.push(`err ${line}`),
        })
      );
      check(
        'an error that is not a TarballError exits 2 with a one-line message and no stack',
        status === 2 &&
          lines.length === 1 &&
          lines[0].startsWith('err check-release-tarball: internal error, the tarball was not checked: the reader fell over') &&
          !lines[0].includes('\n') &&
          !lines[0].includes(' at '),
        `${String(status)}: ${JSON.stringify(lines)}`
      );
      const refused = ran(() =>
        runCli(['--tag', TAG, '--tarball', goodPath, '--manifest', manifestPath], {
          check: () => {
            throw new TarballError('the reader refused');
          },
          out: () => {},
          err: (line) => lines.push(`err ${line}`),
        })
      );
      check('and a TarballError is still exit 1, so the two are told apart', refused === 1);
    }
    for (const [name, args] of [
      ['no arguments', []],
      ['no tag', ['--tarball', goodPath, '--manifest', manifestPath]],
      ['no tarball', ['--tag', TAG, '--manifest', manifestPath]],
      ['no manifest', ['--tag', TAG, '--tarball', goodPath]],
      ['an unknown option', ['--tag', TAG, '--tarball', goodPath, '--manifest', manifestPath, '--force']],
      ['a positional argument', ['--tag', TAG, '--tarball', goodPath, '--manifest', manifestPath, 'extra']],
      ['an unreadable tarball', ['--tag', TAG, '--tarball', join(dir, 'missing.tar.gz'), '--manifest', manifestPath]],
      ['an unreadable bundle', ['--tag', TAG, '--tarball', goodPath, '--manifest', manifestPath, '--sigstore-bundle', join(dir, 'missing')]],
    ]) {
      const result = run(...args);
      check(`${name} is a usage error (exit 2), not a refusal`, result.status === 2 && result.stderr.includes('usage:'), `${result.status}: ${result.stderr}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---- The binding: what the manifest allows the tarball to hold ----

console.log('\nThe tarball must hold the files of SHA256SUMS and nothing else\n');

refuses('an extra file that the manifest does not list is refused', () => bind(packRelease({ add: [['evil.js', Buffer.from('steal()\n')]] })), '1 unlisted (first "evil.js")');
refuses(
  'a file in a subdirectory named like the manifest is still unlisted',
  () => bind(packRelease({ add: [['sub/SHA256SUMS', MANIFEST]] })),
  '1 unlisted (first "sub/SHA256SUMS")'
);
refuses(
  'a file the manifest lists but the tarball lacks is refused',
  () => bind(packRelease({ omit: ['_next/static/chunks/main-0123456789abcdef.js'] })),
  '1 missing (first "_next/static/chunks/main-0123456789abcdef.js")'
);
refuses(
  'a listed file whose bytes were changed is refused',
  () => bind(packRelease({ replace: new Map([['index.html', Buffer.from('<script>steal()</script>\n')]]) })),
  '1 changed (first "index.html")'
);
refuses(
  'a SHA256SUMS inside the tarball that differs from the given one is refused, even when the files match it',
  () => {
    const other = new Map(FILES).set('index.html', Buffer.from('other\n'));
    return bind(packRelease({ files: other, manifest: manifestOf(other) }));
  },
  'is not the given SHA256SUMS'
);
refuses(
  'an embedded SHA256SUMS with one trailing byte is refused',
  () => bind(packRelease({ embedded: Buffer.concat([MANIFEST, Buffer.from('\n')]) })),
  'is not the given SHA256SUMS'
);
refuses('a tarball with no SHA256SUMS is refused', () => bind(packRelease({ omit: ['SHA256SUMS'] })), 'holds no SHA256SUMS');
refuses(
  'a SHA256SUMS.sigstore that differs from the given bundle is refused',
  () => bind(packRelease({ bundle: Buffer.from('{"swapped":true}') })),
  'SHA256SUMS.sigstore inside the tarball is not the given Sigstore bundle'
);
refuses('a non-empty .nojekyll is refused', () => bind(packRelease({ nojekyll: Buffer.from('x') })), 'is not empty');
refuses(
  'a tarball with the files of a different tag is refused',
  () => bind(packRelease({ tag: 'v9.9.8' })),
  'is outside the top directory "keymaker-v9.9.9"'
);
refuses(
  'several problems are all counted',
  () =>
    bind(
      packRelease({
        add: [['evil.js', Buffer.from('x')]],
        omit: ['licenses/NOTICE.txt'],
        replace: new Map([['index.html', Buffer.from('x')]]),
      })
    ),
  '1 unlisted (first "evil.js"), 1 missing (first "licenses/NOTICE.txt"), 1 changed (first "index.html")'
);
// A name given twice must not let the second copy overwrite the first in a
// reader that keeps the last, or let the first stand in a reader that keeps
// the first. The copies here are identical, so a reader that only hashes what
// it keeps would pass both.
refuses(
  'a file name that occurs twice is refused even when both copies are the listed bytes',
  () => bind(packRelease({ add: [['index.html', FILES.get('index.html')]] })),
  'the name "index.html" occurs twice'
);
refuses(
  'a file and a directory of the same name are refused',
  () => bind(packRelease({ raw: [tarDir(`${ROOT}/index.html`)] })),
  'occurs twice'
);
refuses(
  'a file that is also the parent of another name is refused',
  () => bind(packRelease({ add: [['index.html/inner', Buffer.from('x')]] })),
  '"index.html" is both a file and the parent of "index.html/inner"'
);
refuses(
  'the top directory given as a file is refused',
  () => bind(packRelease({ dirs: false, raw: [tarMember(ROOT, Buffer.from('x'))] })),
  'is a file where the top directory belongs'
);
refuses(
  'a member outside the top directory is refused',
  () => bind(packRelease({ raw: [tarMember('evil/x.js', Buffer.from('x'))] })),
  'is outside the top directory'
);
refuses(
  'a member of another top directory with the right prefix as text is refused (no prefix match without the slash)',
  () => bind(packRelease({ raw: [tarMember(`${ROOT}-evil/x.js`, Buffer.from('x'))] })),
  'is outside the top directory'
);

// ---- Member types ----

console.log('\nOnly regular files and directories\n');

for (const [name, type, options] of [
  ['a symbolic link', '2', { linkname: 'index.html' }],
  ['a hard link', '1', { linkname: `${ROOT}/index.html` }],
  ['a character device', '3', {}],
  ['a block device', '4', {}],
  ['a FIFO', '6', {}],
  ['a contiguous file', '7', {}],
  ['a pax extended header', 'x', {}],
  ['a pax global header', 'g', {}],
  ['a sparse file', 'S', {}],
  ['a GNU long link name', 'K', {}],
  ['a GNU volume header', 'V', {}],
  ['an unknown type', 'Z', {}],
]) {
  refuses(`${name} is refused`, () => bind(packRelease({ add: [['link', Buffer.alloc(0), { type, ...options }]] })), 'only regular files and directories are accepted');
}
refuses('a member of the old NUL type is refused', () => bind(packRelease({ add: [['old', Buffer.alloc(0), { type: '\0' }]] })), 'only regular files and directories');
refuses('a regular file with a link name is refused', () => bind(packRelease({ add: [['x', Buffer.from('x'), { linkname: 'y' }]] })), 'has a link name');
refuses('a directory with a size is refused', () => bind(packRelease({ raw: [tarMember(`${ROOT}/d/`, Buffer.from('hello'), { type: '5' })] })), 'has a size');
refuses('a regular file named with a trailing slash is refused', () => bind(packRelease({ add: [['d/', Buffer.from('x')]] })), 'ends in a slash');

// ---- Names ----

console.log('\nNames the manifest cannot match are refused\n');

const named = (rawName, data = Buffer.from('x')) => () => bind(packRelease({ raw: [tarMember(rawName, data)] }));
refuses('an absolute name', named('/etc/cron.d/x'), 'is absolute');
refuses('a ".." part', named(`${ROOT}/../x`), 'has a ".." part');
refuses('a "." part', named(`${ROOT}/./x`), 'has a "." part');
refuses('an empty part', named(`${ROOT}//x`), 'has an empty part');
refuses('a backslash', named(`${ROOT}/a\\b`), 'has a backslash');
refuses('a control character (newline)', named(`${ROOT}/a\nb`), 'has a control character');
refuses('a control character (ESC)', named(`${ROOT}/a\x1b[2Kb`), 'has a control character');
refuses('a C1 control character (U+009B)', named(`${ROOT}/a\u009bb`), 'has a control character');
refuses('a name that is not UTF-8', () => bind(packRelease({ raw: [tarMember(Buffer.concat([Buffer.from(`${ROOT}/`), Buffer.from([0xff, 0xfe])]), Buffer.from('x'))] })), 'is not valid UTF-8');
{
  // A name over 100 bytes is read from the long-name header. The header's own
  // field must agree with it, or the member has two names.
  const longName = `${ROOT}/${'d'.repeat(120)}`;
  const longData = Buffer.concat([Buffer.from(longName), Buffer.from([0])]);
  const pad = Buffer.alloc((512 - (longData.length % 512)) % 512);
  const l = Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: longData.length, mode: 0 }), longData, pad]);
  const body = Buffer.from('x');
  const memberFor = (field) => Buffer.concat([tarHeader({ name: field, size: 1 }), body, Buffer.alloc(511)]);
  refuses('a long name that the member header contradicts', () => bind(packRelease({ raw: [l, memberFor(`${ROOT}/other`)] })), 'differs from its long-name header');
  refuses('two long-name headers in a row', () => bind(packRelease({ raw: [l, l, memberFor(longName.slice(0, 99))] })), 'two GNU long-name headers in a row');
  refuses('a long-name header followed by no member', () => bind(packRelease({ rawEnd: [l] })), 'is followed by no member');
  refuses(
    'a long-name header in a POSIX ustar archive',
    () => bind(packRelease({ raw: [Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: longData.length, mode: 0, magic: 'posix' }), longData, pad])] })),
    'outside the GNU format'
  );
  const noNul = Buffer.from(longName);
  refuses(
    'a long name with no terminating NUL',
    () => bind(packRelease({ raw: [Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: noNul.length, mode: 0 }), noNul, Buffer.alloc((512 - (noNul.length % 512)) % 512)])] })),
    'not one NUL-terminated string'
  );
  const inner = Buffer.from(`${ROOT}/a\0b\0`);
  refuses(
    'a long name with a NUL inside it',
    () => bind(packRelease({ raw: [Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: inner.length, mode: 0 }), inner, Buffer.alloc(512 - inner.length)])] })),
    'not one NUL-terminated string'
  );
  refuses(
    'a long-name header of 5000 bytes',
    () => bind(packRelease({ raw: [Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: 5000, mode: 0 }), Buffer.alloc(5120)])] })),
    'a GNU long-name header of 5000 bytes'
  );
}

// ---- The archive framing ----

console.log('\nHeaders, padding and the end of the archive\n');

const tarOf = (options = {}) => packRelease({ ...options, compress: false });
{
  const t = tarOf();
  const flipped = Buffer.from(t);
  flipped[3] ^= 1; // a byte of the first header's name
  refuses('a header whose checksum is wrong', () => bind(gz(flipped)), 'a header checksum is');
  const garbled = Buffer.from(t);
  garbled.fill(0x41, 148, 156);
  refuses('a checksum field that is not octal', () => bind(gz(garbled)), 'checksum field is not');
  refuses('a header with the wrong magic', () => bind(packRelease({ add: [['x', Buffer.from('x'), { magic: 'notustar' }]] })), 'not ustar or GNU tar');
  refuses('an old V7 header with no magic', () => bind(packRelease({ add: [['x', Buffer.from('x'), { magic: '\0\0\0\0\0\0\0\0' }]] })), 'not ustar or GNU tar');
  refuses(
    'a GNU header that uses its extended fields',
    () => bind(packRelease({ add: [['x', Buffer.from('x'), { tail: Buffer.from([1]) }]] })),
    'uses its extended fields'
  );
  refuses(
    'a ustar header with bytes after its prefix field',
    () => bind(packRelease({ add: [['x', Buffer.from('x'), { magic: 'posix', tail: Buffer.concat([Buffer.alloc(155), Buffer.from([1])]) }]] })),
    'bytes after its prefix field'
  );
  refuses(
    'a base-256 size',
    () => bind(packRelease({ add: [['x', Buffer.from('hello'), { size: Buffer.from([0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]) }]] })),
    'base-256 form'
  );
  refuses('a size that is not octal', () => bind(packRelease({ add: [['x', Buffer.from('hello'), { size: '0000000abcd\0' }]] })), 'size field is not');
  refuses('a size that runs past the archive', () => bind(packRelease({ add: [['x', Buffer.from('hello'), { size: '77777777777\0' }]] })), 'ends inside a member');
  refuses('non-zero padding after a member', () => bind(packRelease({ add: [['x', Buffer.from('hello'), { dirtyPad: true }]] })), 'padding after a member is not zero');
  refuses('an archive with no end marker', () => bind(packRelease({ blocks: 0 })), 'no end-of-archive marker');
  refuses('an archive ended by one zero block', () => bind(packRelease({ blocks: 1 })), 'single zero block');
  refuses('an archive that stops inside a header', () => bind(gz(t.subarray(0, 512 * 3 + 100))), 'ends inside');
  refuses('bytes after the end marker', () => bind(packRelease({ junk: Buffer.from('trailing') })), 'bytes other than zeros follow the end of the archive');
  refuses('one non-zero byte in the padding after the end marker', () => bind(packRelease({ record: false, junk: Buffer.from([1]) })), 'bytes other than zeros follow');
  refuses(
    'a second archive appended after the first',
    () => bind(gz(Buffer.concat([tarOf(), tarOf({ tag: 'v9.9.8' })]))),
    'bytes other than zeros follow'
  );
  check('zero padding after the end marker is accepted (the 10 KiB record)', ran(() => bind(packRelease({ record: true }))) === FILES.size);
  check('readTar returns files and directories apart', (() => {
    const members = readTar(tarOf());
    return members.some((m) => m.dir && m.path === ROOT) && members.some((m) => !m.dir && m.path === `${ROOT}/index.html`);
  })());
  check('readTar of a bare end marker is empty', readTar(makeTar([])).length === 0);
}

// ---- gzip ----

console.log('\nThe gzip layer\n');

const flip = (buf, at, mask = 0xff) => {
  const copy = Buffer.from(buf);
  copy[at] ^= mask;
  return copy;
};
refuses('text that is not gzip', () => bind(Buffer.from('FAKE TEST TARBALL, two lines of text saying so.\n')), 'no 1f 8b magic');
refuses('a file too short to be gzip', () => bind(Buffer.from([0x1f, 0x8b, 8, 0])), 'too short');
refuses('an empty file', () => bind(Buffer.alloc(0)), 'too short');
refuses('a gzip member followed by one more byte', () => bind(Buffer.concat([good, Buffer.from([0])])), '1 byte(s) follow the gzip member');
refuses('a gzip member followed by text', () => bind(Buffer.concat([good, Buffer.from('trailing garbage')])), 'byte(s) follow the gzip member');
refuses('two gzip members in one file', () => bind(Buffer.concat([good, gz(Buffer.alloc(1024))])), 'byte(s) follow the gzip member');
refuses('a gzip file with its trailer cut off', () => bind(good.subarray(0, good.length - 5)), 'no complete trailer');
refuses('a gzip file cut in the middle of the stream', () => bind(good.subarray(0, 60)), 'does not decompress');
refuses('a gzip file with a wrong CRC-32', () => bind(flip(good, good.length - 8)), 'CRC-32 does not match');
refuses('a gzip file with a wrong size field', () => bind(flip(good, good.length - 1)), 'size field does not match');
refuses('a gzip file with a stored name (FNAME flag)', () => bind(flip(good, 3, 0x08)), 'header flags are 0x8');
refuses('a gzip file with an unknown compression method', () => bind(flip(good, 2, 0x08)), 'not deflate');
refuses(
  'a deflate stream that does not inflate',
  () => bind(Buffer.concat([good.subarray(0, 10), Buffer.alloc(40, 0xff), good.subarray(good.length - 8)])),
  'does not decompress'
);
{
  const big = gz(Buffer.alloc(3 * 1024 * 1024));
  refuses('a stream that inflates past the limit (a compression bomb)', () => gunzipStrict(big, 1024 * 1024), 'decompresses to more than 1048576 bytes');
  check('the same stream is read when the limit allows it', gunzipStrict(big, 4 * 1024 * 1024).length === 3 * 1024 * 1024);
  check('the default limit is 512 MiB', MAX_DECOMPRESSED_BYTES === 512 * 1024 * 1024);
}
refuses('node\'s own gzip header with a name stored (gzip without -n)', () => bind(Buffer.concat([Buffer.from([0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3]), Buffer.from('x.tar\0'), gzipSync(tarOf()).subarray(10)])), 'header flags are 0x8');
refuses('a tarball not given as bytes', () => checkReleaseTarball({ tarball: 'text', manifest: MANIFEST, tag: TAG }), 'not given as bytes');

// ---- The manifest ----

console.log('\nSHA256SUMS is read as strictly\n');

const h = sha256('x');
const entry = (name) => `${h}  ${name}\n`;
for (const [name, text, fragment] of [
  ['an empty manifest', '', 'is empty'],
  ['a manifest with no final line feed', `${h}  a.js`, 'does not end with a line feed'],
  ['a manifest with CRLF line ends', `${h}  a.js\r\n`, 'has a control character'],
  ['an uppercase hash', `${h.toUpperCase()}  a.js\n`, 'line 1 is not'],
  ['a 63-digit hash', `${h.slice(1)}  a.js\n`, 'line 1 is not'],
  ['one space after the hash', `${h} a.js\n`, 'line 1 is not'],
  ['a binary-mode star', `${h} *a.js\n`, 'line 1 is not'],
  ['a blank line', `${entry('a.js')}\n${entry('b.js')}`, 'line 2 is not'],
  ['a name listed twice', entry('a.js') + entry('a.js'), 'lists "a.js" twice'],
  ['a ".." name', entry('../a.js'), 'has a ".." part'],
  ['an absolute name', entry('/a.js'), 'is absolute'],
  ['a backslash name', entry('a\\b.js'), 'has a backslash'],
  ['a directory name', entry('dir/'), 'has an empty part'],
  ['SHA256SUMS listed in itself', entry('index.html') + entry('SHA256SUMS'), 'which is never listed'],
  ['SHA256SUMS.sigstore listed', entry('index.html') + entry('SHA256SUMS.sigstore'), 'which is never listed'],
  ['.nojekyll listed', entry('index.html') + entry('.nojekyll'), 'which is never listed'],
]) {
  refuses(`manifest refused: ${name}`, () => parseManifestStrict(Buffer.from(text)), fragment);
}
refuses('a manifest that is not UTF-8', () => parseManifestStrict(Buffer.concat([Buffer.from(`${h}  a`), Buffer.from([0xff]), Buffer.from('.js\n')])), 'not valid UTF-8');
check('a good manifest parses to its entries', parseManifestStrict(MANIFEST).size === FILES.size);
refuses(
  'a bad manifest is refused through the check too, whatever the tarball holds',
  () => checkReleaseTarball({ tarball: good, manifest: Buffer.from(`${h}  index.html`), tag: TAG }),
  'does not end with a line feed'
);

// ---- Directories ----

console.log('\nDirectories: the top one and those above a file, and no others\n');

const dirAt = (name, options) => tarDir(`${ROOT}/${name}`, options);
refuses('an empty directory at the top level', () => bind(packRelease({ rawEnd: [dirAt('empty')] })), 'the directory "empty" lies above no file');
refuses('an empty directory below a real one', () => bind(packRelease({ rawEnd: [dirAt('licenses/empty')] })), '"licenses/empty" lies above no file');
refuses('a directory named like a repository, .git', () => bind(packRelease({ rawEnd: [dirAt('.git')] })), 'the directory ".git" lies above no file');
refuses('a directory that no listed file lies under, though a sibling path is listed', () => bind(packRelease({ rawEnd: [dirAt('_next/static/other')] })), 'lies above no file');
refuses('a directory named like the packed .nojekyll file', () => bind(packRelease({ rawEnd: [dirAt('.nojekyll')] })), 'occurs twice');
refuses('a directory named like the packed SHA256SUMS.sigstore file', () => bind(packRelease({ rawEnd: [dirAt('SHA256SUMS.sigstore')] })), 'occurs twice');
refuses(
  'a directory above only an unlisted file: the file is what is refused',
  () => bind(packRelease({ add: [['evil/x.js', Buffer.from('x')]] })),
  '1 unlisted (first "evil/x.js")'
);
refuses(
  'a chain of directories with no file at the bottom',
  () => bind(packRelease({ rawEnd: [dirAt('a'), dirAt('a/b')] })),
  'lies above no file'
);
check('the top directory alone is not an unlisted directory', ran(() => bind(packRelease({ dirs: false }))) === FILES.size);
check('every directory above a listed file is accepted, however deep', ran(() => bind(packRelease())) === FILES.size);
check(
  'a directory entry that comes after the files inside it is accepted',
  ran(() => bind(packRelease({ dirs: false, rawEnd: [dirAt('licenses')] }))) === FILES.size
);

// ---- Names that collide ----

console.log('\nNames that would unpack onto one another\n');

const ONE_NAME = 'are one name once case and Unicode form are ignored';
const X = Buffer.from('x');
const extra = (name) => () => bind(packRelease({ add: [[name, X]] }));
const extras = (...names) => () => bind(packRelease({ add: names.map((name) => [name, X]) }));
refuses('a file that differs from a listed file only in case', extra('INDEX.HTML'), ONE_NAME);
refuses('a file whose directory differs in case from a real one', extra('Licenses/other.txt'), ONE_NAME);
refuses('a deep path that differs only in the case of a middle directory', extra('_next/Static/chunks/x.js'), ONE_NAME);
refuses('a directory entry that differs in case from a file', () => bind(packRelease({ rawEnd: [dirAt('INDEX.html')] })), ONE_NAME);
refuses('a directory entry that differs in case from a directory', () => bind(packRelease({ rawEnd: [dirAt('LICENSES')] })), ONE_NAME);
refuses('a ligature that folds onto letters (U+FB01 and "fi")', extras('file.js', 'ﬁle.js'), ONE_NAME);
refuses('fullwidth letters that fold onto ASCII', extras('file.js', 'ｆｉｌｅ.js'), ONE_NAME);
refuses('a sharp s that case-folds onto "ss"', extras('strasse.js', 'straße.js'), ONE_NAME);
refuses('a dotless i that upper-cases onto I and so onto i', extras('i.js', 'ı.js'), ONE_NAME);
refuses('a Greek final sigma against the ordinary one', extras('σ.js', 'ς.js'), ONE_NAME);
refuses(
  'a precomposed and a decomposed e-acute: the decomposed one is not NFC',
  extras('café.js', 'café.js'),
  'is not in Unicode normalisation form C'
);
refuses('a name that is not NFC on its own (the Kelvin sign, which normalises to K)', extra('K.js'), 'is not in Unicode normalisation form C');
refuses('a name that is not NFC on its own (a decomposed Angstrom, A and a ring)', extra('Å.js'), 'is not in Unicode normalisation form C');
{
  const accepted = new Map(FILES);
  for (const name of ['café.js', 'a b.js', 'console.js', 'com10.js', 'aux1.js', 'My.File.js', '.well-known/x', 'dir.name/x', 'über/été.js']) {
    accepted.set(name, Buffer.from(`${name}\n`));
  }
  check(
    'plain names are accepted: NFC accents, inner spaces and dots, near-misses of device names',
    ran(() => bind(packRelease({ files: accepted }), { manifest: manifestOf(accepted) })) === accepted.size
  );
}

// ---- Names that mean something else somewhere else ----

console.log('\nNames that mean something else on another system\n');

for (const name of ['a.', 'a ', 'dir./x', 'index.html.', 'dir /x']) {
  refuses(`a part ending in a dot or a space: ${JSON.stringify(name)}`, extra(name), 'a part ending in a dot or a space');
}
for (const device of ['CON', 'con', 'PRN', 'AUX', 'NUL', 'COM1', 'com9', 'LPT1', 'lpt9', 'Con.txt', 'aux.tar.gz', 'COM¹', 'LPT².js', 'dir/NUL/x']) {
  refuses(`device name ${JSON.stringify(device)}`, extra(device), 'a Windows device name');
}
for (const ch of [':', '<', '>', '"', '|', '?', '*']) {
  refuses(`reserved character ${JSON.stringify(ch)}`, extra(`a${ch}b`), 'a character Windows reserves');
}
refuses('an alternate data stream name', extra('index.html:evil'), 'a character Windows reserves');
refuses('a zero-width space (U+200B)', extra('a​b.js'), 'a format or separator character');
refuses('a right-to-left override (U+202E)', extra('a‮b.js'), 'a format or separator character');
refuses('a byte order mark inside a name (U+FEFF)', extra('a﻿b.js'), 'a format or separator character');
refuses('a left-to-right isolate (U+2066)', extra('a⁦b.js'), 'a format or separator character');
refuses('a line separator (U+2028)', extra('a b.js'), 'a format or separator character');
refuses('a paragraph separator (U+2029)', extra('a b.js'), 'a format or separator character');
refuses('a DEL character', extra('a\u007fb.js'), 'has a control character');

// ---- The manifest's own names ----

console.log('\nThe manifest is held to the same names\n');

function entry0(name) {
  return `${sha256('x')}  ${name}\n`;
}
for (const [name, text, fragment] of [
  ['two names that differ only in case', entry0('a.js') + entry0('A.js'), 'SHA256SUMS line 2: '],
  ['a file and a directory that differ in case', entry0('a') + entry0('A/b'), 'SHA256SUMS line 2: '],
  ['a ligature name and its letters', entry0('file.js') + entry0('ﬁle.js'), ONE_NAME],
  ['a file that is also a parent, parent first', entry0('a') + entry0('a/b'), 'is both a file and the parent of'],
  ['a file that is also a parent, parent last', entry0('a/b') + entry0('a'), 'is both a file and the parent of'],
  ['a name not in NFC', entry0('café.js'), 'is not in Unicode normalisation form C'],
  ['a trailing dot', entry0('a.'), 'a part ending in a dot or a space'],
  ['a trailing space', entry0('a '), 'a part ending in a dot or a space'],
  ['a Windows device name', entry0('dir/NUL.txt'), 'a Windows device name'],
  ['a reserved character', entry0('a:b'), 'a character Windows reserves'],
  ['a zero-width character', entry0('a​b'), 'a format or separator character'],
  ['SHA256SUMS.sigstore.json', entry0('index.html') + entry0('SHA256SUMS.sigstore.json'), 'which is never listed'],
]) {
  refuses(`manifest refused: ${name}`, () => parseManifestStrict(Buffer.from(text)), fragment);
}
check(
  'the manifest check names the line when names collide',
  (() => {
    const error = thrownBy(() => parseManifestStrict(Buffer.from(entry0('a.js') + entry0('b.js') + entry0('B.JS'))));
    return error instanceof TarballError && error.message.startsWith('SHA256SUMS line 3: ');
  })()
);
refuses(
  'a collision between the manifest names is reported through the full check, before the tarball is read',
  () => checkReleaseTarball({ tarball: Buffer.from('not even gzip'), manifest: Buffer.from(entry0('a.js') + entry0('A.js')), tag: TAG }),
  'SHA256SUMS line 2: '
);
refuses(
  'a tarball may not hold SHA256SUMS.sigstore.json either, listed or not',
  () => bind(packRelease({ add: [['SHA256SUMS.sigstore.json', Buffer.from('{}')]] })),
  '1 unlisted (first "SHA256SUMS.sigstore.json")'
);

// ---- Metadata ----

console.log('\nOwner, time and mode\n');

// A listed file packed with one header field changed, so the only thing wrong is the field.
const listedWith = (options) => () => {
  const files = new Map(FILES).set('x.js', X);
  return bind(packRelease({ files, omit: ['x.js'], add: [['x.js', X, options]] }), { manifest: manifestOf(files) });
};
// The directory `licenses`, which holds a listed file, with one header field changed.
const dirWith = (options) => () => bind(packRelease({ dirs: false, raw: [tarDir(ROOT), dirAt('licenses', options)] }));
check('the control for the next checks: a listed file added by hand is accepted', thrownBy(listedWith({})) === null, String(thrownBy(listedWith({}))));
for (const [mode, label] of [
  [0o644, 'rw-r--r--'],
  [0o755, 'rwxr-xr-x'],
  [0o600, 'rw-------'],
  [0o400, 'r--------'],
  [0o444, 'r--r--r--'],
  [0o700, 'rwx------'],
  [0o640, 'rw-r-----'],
  [0o705, 'rwx---r-x'],
]) {
  check(`file mode ${mode.toString(8)} (${label}) is accepted`, thrownBy(listedWith({ mode })) === null, String(thrownBy(listedWith({ mode }))));
}
for (const [mode, fragment, label] of [
  [0o664, 'writable by its group', 'group write'],
  [0o646, 'writable by its group or by others', 'other write'],
  [0o666, 'writable by its group or by others', 'world write'],
  [0o620, 'writable by its group', 'group write only'],
  [0o602, 'writable by its group or by others', 'other write only'],
  [0o4755, 'above the permission bits', 'set-user-ID'],
  [0o2755, 'above the permission bits', 'set-group-ID'],
  [0o1755, 'above the permission bits', 'sticky'],
  [0o4644, 'above the permission bits', 'set-user-ID on a 644 file'],
  [0o10644, 'above the permission bits', 'a bit above the set-ID bits (0o10000)'],
  [0o0, 'its owner cannot read', 'mode 0'],
  [0o200, 'its owner cannot read', 'write-only'],
  [0o044, 'its owner cannot read', 'group and other read, none for the owner'],
  [0o100, 'its owner cannot read', 'execute-only'],
  [0o777, 'writable by its group or by others', 'mode 777'],
]) {
  refuses(`file mode ${mode.toString(8)} (${label})`, listedWith({ mode }), fragment);
}
for (const mode of [0o755, 0o700, 0o500, 0o555, 0o750, 0o705]) {
  check(`directory mode ${mode.toString(8)} is accepted`, thrownBy(dirWith({ mode })) === null, String(thrownBy(dirWith({ mode }))));
}
for (const [mode, fragment, label] of [
  [0o775, 'writable by its group', 'group write'],
  [0o757, 'writable by its group or by others', 'other write'],
  [0o4755, 'above the permission bits', 'set-user-ID'],
  [0o2755, 'above the permission bits', 'set-group-ID'],
  [0o1777, 'above the permission bits', 'sticky and world-writable (/tmp)'],
  [0o644, 'cannot read and enter', 'no search bit'],
  [0o444, 'cannot read and enter', 'read only'],
  [0o455, 'cannot read and enter', 'no owner read'],
  [0o055, 'cannot read and enter', 'owner has nothing'],
  [0o0, 'cannot read and enter', 'mode 0'],
  [0o300, 'cannot read and enter', 'owner write and search but not read'],
  [0o600, 'cannot read and enter', 'owner read and write but not search'],
]) {
  refuses(`directory mode ${mode.toString(8)} (${label})`, dirWith({ mode }), fragment);
}
refuses('the top directory with a bad mode', () => bind(packRelease({ dirs: false, raw: [tarDir(ROOT, { mode: 0o777 })] })), 'writable by its group or by others');
refuses('a mode that is not octal digits', listedWith({ mode: '00000x4\0' }), 'mode field is not 7 octal digits and a NUL');
refuses('a mode ended by a space instead of a NUL', listedWith({ mode: '0000644 ' }), 'mode field is not 7 octal digits and a NUL');
refuses('a mode with leading spaces', listedWith({ mode: '  644\0\0\0' }), 'mode field is not 7 octal digits and a NUL');
refuses('a mode of six digits and two NULs', listedWith({ mode: '000644\0\0' }), 'mode field is not 7 octal digits and a NUL');
refuses('a base-256 mode', listedWith({ mode: Buffer.from([0x80, 0, 0, 0, 0, 0x01, 0xa4, 0]) }), 'base-256 form');
refuses('an owner uid of 1000', listedWith({ uid: 1000 }), 'owner uid other than 0');
refuses('an owner gid of 1000', listedWith({ gid: 1000 }), 'owner gid other than 0');
refuses('an owner uid that is not octal', listedWith({ uid: '000x000\0' }), 'uid field is not 7 octal digits and a NUL');
refuses('a base-256 uid', listedWith({ uid: Buffer.from([0x80, 0, 0, 0, 0, 0, 0, 1]) }), 'base-256 form');
refuses('a gid ended by a space', listedWith({ gid: '0000000 ' }), 'gid field is not 7 octal digits and a NUL');
refuses('a modification time of one second', listedWith({ mtime: 1 }), 'modification time other than 0');
refuses('a modification time in 2026', listedWith({ mtime: 1796000000 }), 'modification time other than 0');
refuses('a modification time that is not octal', listedWith({ mtime: '0000000000z\0' }), 'mtime field is not 11 octal digits and a NUL');
refuses('a modification time ended by a space', listedWith({ mtime: '00000000000 ' }), 'mtime field is not 11 octal digits and a NUL');
refuses('a user name', listedWith({ uname: 'root' }), 'carries a user or group name');
refuses('a group name', listedWith({ gname: 'staff' }), 'carries a user or group name');
refuses('device major numbers written as zero digits', listedWith({ devmajor: '0000000\0' }), 'carries device numbers');
refuses('a device minor number', listedWith({ devminor: '0000001\0' }), 'carries device numbers');
refuses('a size with the field ended by a space', listedWith({ size: '00000000001 ' }), 'size field is not 11 octal digits and a NUL');
refuses('a size with leading spaces', listedWith({ size: '          1\0' }), 'size field is not 11 octal digits and a NUL');
refuses('a directory with an owner uid of 1000', () => bind(packRelease({ dirs: false, raw: [tarDir(ROOT, { uid: 1000 })] })), 'owner uid other than 0');
refuses('a directory with a modification time', () => bind(packRelease({ dirs: false, raw: [tarDir(ROOT, { mtime: 5 })] })), 'modification time other than 0');
{
  const longName = `${'d'.repeat(120)}/x.js`;
  const longFiles = new Map(FILES).set(longName, X);
  const longWith = (longOptions) => () =>
    bind(packRelease({ files: longFiles, omit: [longName], add: [[longName, X, { longOptions }]] }), { manifest: manifestOf(longFiles) });
  check('the control for the long-name checks: a listed long name is accepted', thrownBy(longWith({})) === null, String(thrownBy(longWith({}))));
  refuses('a long-name header with an owner uid of 1000', longWith({ uid: 1000 }), 'owner uid other than 0');
  refuses('a long-name header with a user name', longWith({ uname: 'root' }), 'carries a user or group name');
  refuses('a long-name header with a modification time', longWith({ mtime: 9 }), 'modification time other than 0');
  check('the long-name header is not bound to a mode, only to owner, time and names', thrownBy(longWith({ mode: 0o777 })) === null, String(thrownBy(longWith({ mode: 0o777 }))));
  // What section 11.4 says of an L header and of the member after it: the
  // member's own name field must be a prefix of the long name (empty will do),
  // and the L header's own name, mode and link name are not read.
  const headerNameWith = (headerName) => () =>
    bind(packRelease({ files: longFiles, omit: [longName], add: [[longName, X, { headerName }]] }), { manifest: manifestOf(longFiles) });
  check('a member whose own name field is empty is accepted after a long-name header', thrownBy(headerNameWith('')) === null, String(thrownBy(headerNameWith(''))));
  check('a member whose own name field is a short prefix of the long name is accepted', thrownBy(headerNameWith(`${ROOT}/ddd`)) === null, String(thrownBy(headerNameWith(`${ROOT}/ddd`))));
  check('a member whose own name field is the whole long name\'s first 99 bytes is accepted (what GNU tar writes)', thrownBy(longWith({})) === null);
  refuses('a member whose own name field is not a prefix of the long name', headerNameWith(`${ROOT}/e`), 'differs from its long-name header');
  check(
    'an L header with its own name, mode and link name set to anything is accepted: they are not read',
    thrownBy(longWith({ name: 'whatever', mode: 0o4777, linkname: 'elsewhere' })) === null,
    String(thrownBy(longWith({ name: 'whatever', mode: 0o4777, linkname: 'elsewhere' })))
  );
  refuses('an L header whose own name field has bytes after its NUL', longWith({ name: Buffer.from('ab\0cd') }), 'name field has bytes after its terminator');
}

// ---- The text fields and the reserved bytes ----

console.log('\nText fields and reserved bytes\n');

refuses(
  'a name field with bytes after its terminating NUL',
  () => bind(packRelease({ raw: [tarMember(Buffer.concat([Buffer.from(`${ROOT}/a\0`), Buffer.from('junk')]), X)] })),
  'name field has bytes after its terminator'
);
refuses(
  'a ustar prefix field with bytes after its terminating NUL',
  () => bind(packRelease({ add: [['x', X, { magic: 'posix', tail: Buffer.from(`${ROOT}\0junk`) }]] })),
  'prefix field has bytes after its terminator'
);
{
  // The checksum is summed with its own eight bytes read as spaces, so the
  // byte after the NUL does not change the sum and only the form check sees it.
  const headerPatched = (patch) => {
    const t = Buffer.from(packRelease({ compress: false }));
    patch(t);
    return gz(t);
  };
  refuses('a checksum field whose last byte is not a space', () => bind(headerPatched((t) => { t[155] = 0x58; })), 'checksum field is not 6 octal digits, a NUL and a space');
  refuses('a checksum field whose last byte is a NUL', () => bind(headerPatched((t) => { t[155] = 0; })), 'checksum field is not 6 octal digits, a NUL and a space');
  refuses(
    'a checksum field written space then NUL',
    () => bind(headerPatched((t) => { t[154] = 0x20; t[155] = 0; })),
    'checksum field is not 6 octal digits, a NUL and a space'
  );
  check('the control for those three: an unpatched header is accepted', ran(() => bind(headerPatched(() => {}))) === FILES.size);
}
refuses(
  'a file made the name of a directory that already has files under it (no directory entries written)',
  () => bind(packRelease({ dirs: false, add: [['licenses', X]] })),
  '"licenses" is both a file and the parent of'
);
refuses('a link name on a directory', () => bind(packRelease({ raw: [tarDir(`${ROOT}/d`, { linkname: 'x' })] })), 'has a link name');
refuses('a typeflag that is a digit other than 0 or 5 (7, contiguous)', () => bind(packRelease({ add: [['x', X, { type: '7' }]] })), 'only regular files and directories');
refuses(
  'a GNU header with a byte in the reserved area at offset 500',
  () => bind(packRelease({ add: [['x', X, { tail: Buffer.concat([Buffer.alloc(155), Buffer.from([7])]) }]] })),
  'uses its extended fields'
);
refuses(
  'a long name of one byte (no name, only the NUL)',
  () => bind(packRelease({ raw: [Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: 1, mode: 0 }), Buffer.alloc(512)])] })),
  'a GNU long-name header of 1 bytes'
);
refuses(
  'a long name of 4097 bytes',
  () => bind(packRelease({ raw: [Buffer.concat([tarHeader({ name: '././@LongLink', type: 'L', size: 4097, mode: 0 }), Buffer.alloc(4608)])] })),
  'a GNU long-name header of 4097 bytes'
);
check(
  'a long name of exactly 4096 bytes is read (and then refused for what it names, not for its size)',
  (() => {
    const name = `${ROOT}/${'a/'.repeat(2039)}x`;
    const bytes = Buffer.concat([Buffer.from(name), Buffer.from([0])]);
    const long = tarHeader({ name: '././@LongLink', type: 'L', size: bytes.length, mode: 0 });
    const body = Buffer.alloc((512 - (bytes.length % 512)) % 512);
    const member = Buffer.concat([tarHeader({ name: name.slice(0, 99), size: 1 }), X, Buffer.alloc(511)]);
    const error = thrownBy(() => bind(packRelease({ raw: [Buffer.concat([long, bytes, body, member])] })));
    return bytes.length === 4096 && error instanceof TarballError && error.message.includes('1 unlisted');
  })()
);

// ---- The embedded Sigstore bundle ----

console.log('\nThe packed SHA256SUMS.sigstore is size-limited, and not otherwise checked\n');

{
  const atLimit = Buffer.alloc(MAX_BUNDLE_BYTES, 0x61);
  const overLimit = Buffer.alloc(MAX_BUNDLE_BYTES + 1, 0x61);
  check('the limit is 64 KiB', MAX_BUNDLE_BYTES === 64 * 1024);
  check('a bundle of exactly the limit is accepted with no bundle given (--no-sigstore)', ran(() => bind(packRelease({ bundle: atLimit }), { sigstoreBundle: null })) === FILES.size);
  check('and with the same bytes given as the bundle', ran(() => bind(packRelease({ bundle: atLimit }), { sigstoreBundle: atLimit })) === FILES.size);
  refuses('a bundle one byte over the limit, with no bundle given', () => bind(packRelease({ bundle: overLimit }), { sigstoreBundle: null }), 'is 65537 bytes, over the 65536 allowed');
  refuses('a bundle one byte over the limit, even when it is the bundle given', () => bind(packRelease({ bundle: overLimit }), { sigstoreBundle: overLimit }), 'over the 65536 allowed');
  refuses('a 10 MiB bundle', () => bind(packRelease({ bundle: Buffer.alloc(10 * 1024 * 1024, 0x61) }), { sigstoreBundle: null }), 'over the 65536 allowed');
  check(
    'without Sigstore the packed bundle is any bytes within the limit (the limit of the guarantee, stated in the design text)',
    ran(() => bind(packRelease({ bundle: Buffer.from([0x6e, 0x6f, 0x74, 0x20, 0x6a, 0x73, 0x6f, 0x6e, 0x00, 0xff]) }), { sigstoreBundle: null })) === FILES.size
  );
  refuses(
    'with Sigstore, a bundle that differs by one byte from the given one is still refused',
    () => bind(packRelease({ bundle: Buffer.concat([BUNDLE_BYTES, Buffer.from(' ')]) })),
    'is not the given Sigstore bundle'
  );
}

// ---- Limits: a small hostile archive is refused early ----

console.log('\nLimits on the number of members and on the total size of the names\n');

{
  // A compressed tarball of a couple of MB can carry ninety thousand 4 KiB
  // names. Read into memory with a tree node per path part, that ran a process
  // out of heap after minutes. The limits refuse it as soon as it is over.
  const deepName = (i) => `${ROOT}/z${i}/${'a/'.repeat(2030)}f`;
  check('the limits are 20000 members and 1 MiB of names', MAX_MEMBERS === 20000 && MAX_NAME_BYTES === 1024 * 1024);
  check('a deep name is near the 4096-byte limit of a long name', deepName(0).length > 4000 && deepName(0).length < 4096);
  const deep = (count) => makeTar(Array.from({ length: count }, (_, i) => tarMember(deepName(i), Buffer.alloc(0))));
  const start = process.hrtime.bigint();
  const refused = thrownBy(() => bind(gz(deep(400))));
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  check(
    `400 members with 4 KiB deep long names are refused for the size of their names, early (${ms.toFixed(0)} ms)`,
    refused instanceof TarballError && refused.message.includes('the member names total more than 1048576 bytes (at member 25') && ms < 20000,
    String(refused)
  );
  check('250 such members, 1.0 MB of names, are still read (the limit is not below it)', ran(() => readTar(deep(250)).length) === 250);
  check('and the same 400 are read when the limit is lifted, as the deep-path tests below do', ran(() => readTar(deep(400), { maxMembers: 20000, maxNameBytes: 2 ** 30 }).length) === 400);

  const tiny = (count) => makeTar(Array.from({ length: count }, (_, i) => tarMember(`${ROOT}/f${i}`, Buffer.alloc(0))));
  check('20000 members are read', ran(() => readTar(tiny(20000)).length) === 20000);
  refuses('20001 members are refused', () => bind(gz(tiny(20001))), 'the archive holds more than 20000 members');

  const long = 'a'.repeat(900);
  const bigManifest = (count, name) => Buffer.from(Array.from({ length: count }, (_, i) => `${sha256('x')}  ${name(i)}\n`).join(''));
  refuses('a manifest of 20001 lines', () => parseManifestStrict(bigManifest(20001, (i) => `f${i}`)), 'has 20001 lines, more than the 20000 allowed');
  check('a manifest of 20000 lines is read', ran(() => parseManifestStrict(bigManifest(20000, (i) => `f${i}`)).size) === 20000);
  refuses(
    'a manifest whose names total more than 1 MiB',
    () => parseManifestStrict(bigManifest(1200, (i) => `${long}${i}`)),
    'the names in SHA256SUMS total more than 1048576 bytes'
  );

  // The limit is in bytes of UTF-8, which is what the design says and what a
  // name costs in memory. Counting UTF-16 units would let a manifest of
  // three-byte characters hold three times as many bytes of names.
  const cjk = '\u6f22'.repeat(299);
  const cjkName = (i) => `${cjk}${i}`;
  const cjkLines = (count) => Array.from({ length: count }, (_, i) => cjkName(i));
  const units = (count) => cjkLines(count).reduce((n, name) => n + name.length, 0);
  const utf8 = (count) => cjkLines(count).reduce((n, name) => n + Buffer.byteLength(name, 'utf8'), 0);
  check(
    'the non-ASCII manifest below is over 1 MiB of UTF-8 and under 1048576 UTF-16 units',
    utf8(1200) > MAX_NAME_BYTES && units(1200) < MAX_NAME_BYTES && utf8(1100) < MAX_NAME_BYTES,
    `${utf8(1200)} bytes, ${units(1200)} units, ${utf8(1100)} bytes at 1100`
  );
  check('a manifest of 1100 three-byte-character names, under 1 MiB of UTF-8, is read', ran(() => parseManifestStrict(bigManifest(1100, cjkName)).size) === 1100);
  refuses(
    'a manifest of 1200 such names, over 1 MiB of UTF-8 but under it in UTF-16 units, is refused',
    () => parseManifestStrict(bigManifest(1200, cjkName)),
    'the names in SHA256SUMS total more than 1048576 bytes'
  );

  // The members are counted as they are read. If the count were made only at
  // the end of the archive, whatever is wrong further on would be reported
  // first, after every earlier member had been read and kept.
  const over = Array.from({ length: 20001 }, (_, i) => tarMember(`${ROOT}/f${i}`, Buffer.alloc(0)));
  refuses(
    'the member limit is reached while reading, before a bad header after the 20001st member',
    () => readTar(makeTar([...over, Buffer.alloc(512, 0x41)])),
    'the archive holds more than 20000 members'
  );
  refuses(
    'and before the archive ends with no end-of-archive marker',
    () => readTar(makeTar(over, { blocks: 0, record: false })),
    'the archive holds more than 20000 members'
  );
  check(
    'the same archives are refused for what follows when the member limit is lifted, so the two checks above can tell the order',
    (() => {
      const lifted = { maxMembers: 2 ** 30, maxNameBytes: MAX_NAME_BYTES * 64 };
      const a = thrownBy(() => readTar(makeTar([...over, Buffer.alloc(512, 0x41)]), lifted));
      const b = thrownBy(() => readTar(makeTar(over, { blocks: 0, record: false }), lifted));
      return a instanceof TarballError && a.message.includes('checksum') && b instanceof TarballError && b.message.includes('no end-of-archive marker');
    })()
  );
}

// ---- Hostile size: deep and wide archives ----

console.log('\nA deep or a wide archive costs time in proportion to its size\n');

{
  // The first version checked every name against the set of files once per
  // ancestor, which is quadratic in depth. The archives here are small enough
  // to build in a moment and large enough that such a check would show.
  const timed = (fn) => {
    const start = process.hrtime.bigint();
    let result = null;
    let error = null;
    try {
      result = fn();
    } catch (e) {
      error = e;
    }
    return { result, error, ms: Number(process.hrtime.bigint() - start) / 1e6 };
  };
  const LIMIT_MS = 20000;
  const refusedWith = (run, fragment) => run.error instanceof TarballError && run.error.message.includes(fragment) && run.ms < LIMIT_MS;

  const deepDir = Array.from({ length: 1900 }, () => 'a').join('/');
  const deepFiles = new Map(FILES);
  for (let i = 0; i < 1200; i++) deepFiles.set(`${deepDir}/f${String(i).padStart(4, '0')}.js`, Buffer.from(`${i}\n`));
  const deepManifest = manifestOf(deepFiles);
  // The deep-path archives are over the limit on the size of the names, which
  // is tested above, so it is lifted here to test the cost of the tree alone.
  const lifted = { maxMembers: MAX_MEMBERS, maxNameBytes: 2 ** 30 };
  const deepTarball = packRelease({ files: deepFiles, manifest: deepManifest, dirs: false });
  const deep = timed(() => bind(deepTarball, { manifest: deepManifest, limits: lifted }));
  check(`a path of 1900 parts under 1200 files is accepted when listed (${deep.ms.toFixed(0)} ms)`, deep.error === null && deep.result === deepFiles.size, String(deep.error));
  check(`and that took under ${LIMIT_MS / 1000} s`, deep.ms < LIMIT_MS, `${deep.ms.toFixed(0)} ms`);

  const parent = timed(() =>
    bind(packRelease({ files: deepFiles, manifest: deepManifest, dirs: false, add: [[`${deepDir}/f0000.js/x`, X]] }), { manifest: deepManifest, limits: lifted })
  );
  check(`a file made the parent of another at the bottom of the deep path is refused, within the bound (${parent.ms.toFixed(0)} ms)`, refusedWith(parent, 'is both a file and the parent of'), String(parent.error));

  const collide = timed(() =>
    bind(packRelease({ files: deepFiles, manifest: deepManifest, dirs: false, add: [[`${deepDir.slice(0, -1)}A/f0000.js`, X]] }), { manifest: deepManifest, limits: lifted })
  );
  check(`a case collision at the last directory of the deep path is found, within the bound (${collide.ms.toFixed(0)} ms)`, refusedWith(collide, ONE_NAME), String(collide.error));

  const wideFiles = new Map(FILES);
  for (let i = 0; i < 15000; i++) wideFiles.set(`wide/f${String(i).padStart(6, '0')}.js`, Buffer.from(`${i}`));
  const wideManifest = manifestOf(wideFiles);
  const wideTarball = packRelease({ files: wideFiles, manifest: wideManifest });
  const wide = timed(() => bind(wideTarball, { manifest: wideManifest }));
  check(`15000 files in one directory are accepted when listed (${wide.ms.toFixed(0)} ms)`, wide.error === null && wide.result === wideFiles.size, String(wide.error));
  check(`and that took under ${LIMIT_MS / 1000} s`, wide.ms < LIMIT_MS, `${wide.ms.toFixed(0)} ms`);
  const wideRefused = timed(() => bind(packRelease({ files: wideFiles, manifest: wideManifest, add: [['wide/F000019.JS', X]] }), { manifest: wideManifest }));
  check(`a case collision among 15000 names is found (${wideRefused.ms.toFixed(0)} ms)`, refusedWith(wideRefused, ONE_NAME), String(wideRefused.error));

  const manyDirs = new Map(FILES);
  for (let i = 0; i < 4000; i++) manyDirs.set(`d${i}/e/f.js`, Buffer.from(`${i}`));
  const manyManifest = manifestOf(manyDirs);
  const many = timed(() => bind(packRelease({ files: manyDirs, manifest: manyManifest }), { manifest: manyManifest }));
  check(`4000 directories of two levels are accepted when listed (${many.ms.toFixed(0)} ms)`, many.error === null && many.result === manyDirs.size && many.ms < LIMIT_MS, String(many.error));

  const listing = [...wideFiles.keys()].sort().map((n) => `${sha256(wideFiles.get(n))}  ${n}\n`).join('');
  const manifestRun = timed(() => parseManifestStrict(Buffer.from(`${listing}${entry0('wide/F000019.JS')}`)));
  check(`a manifest of 15000 names with a case collision at the end is refused (${manifestRun.ms.toFixed(0)} ms)`, refusedWith(manifestRun, ONE_NAME), String(manifestRun.error));
}

// ---- The names the manifest never lists ----

console.log('\nThe reader and scripts/build-manifest.mjs leave out the same names\n');

{
  // Two lists, in two files, that have to say the same thing: the names the
  // builder leaves out of SHA256SUMS and the names the reader refuses in it.
  const source = readFileSync(new URL('./build-manifest.mjs', import.meta.url), 'utf8');
  const setOf = (name) => {
    const m = new RegExp(`const ${name} = new Set\\(\\[([^\\]]*)\\]\\)`).exec(source);
    return m === null ? null : [...m[1].matchAll(/'([^']+)'/g)].map((x) => x[1]);
  };
  const builder = [...(setOf('SELF') ?? []), ...(setOf('DEPLOY_CONTROL') ?? [])].sort();
  check('both lists were found in build-manifest.mjs', setOf('SELF') !== null && setOf('DEPLOY_CONTROL') !== null);
  check(
    `the builder leaves out ${JSON.stringify(builder)} and the reader refuses exactly those`,
    JSON.stringify(builder) === JSON.stringify([...NEVER_LISTED].sort()),
    `reader: ${JSON.stringify([...NEVER_LISTED].sort())}`
  );
}

console.log('');
if (skips) console.log(`${skips} check(s) SKIPPED.`);
if (failures) {
  console.log(`${failures} check(s) failed.`);
  process.exit(1);
}
console.log("All release tarball checks passed.");
