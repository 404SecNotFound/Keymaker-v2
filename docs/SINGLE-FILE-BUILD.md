# A single-file `keymaker.html` that opens from `file://`

Original design note for roadmap 10.1. It records the first experiment
and the six questions that shaped the standalone build.

**Prototype update.** This note preserves the original Next.js experiment.
The [current build](../offline/README.md) compiles the standalone entry
separately. The [archive rehearsal](../offline/README.md#offline-archive-rehearsal)
uses a dedicated manifest. The hosted signatures discussed in Q4 do not
cover this prototype. No offline release has been signed or published.

**Status.** Measured on `main` at `5f78977`, in Chromium 158.0.8127.88 (the
container's Playwright Chromium, revision 1243), Node 22.23, on Linux. Firefox
and WebKit were not available in that container, so nothing here is measured
on them. Every claim below is either a measurement with its number, a reading
of the code with its file named, or labelled \[Inference\] or \[Unverified\].

## Summary

The answer to "can it be done" is yes in Chromium, with six changes to how the
page is built and one feature lost. A throwaway inliner (Appendix A) turned
the production export into one 2,613,220-byte file. Opened from `file://` it
hydrated, encrypted with Argon2id, reloaded and decrypted its own output. The
crypto worker ran from a `blob:` URL and kept the tab responsive. Two clean
builds produced the same file byte for byte.

It did not work by concatenation alone. Six things in the Next.js output had
to be handled, and each needs a gate if this is built.

1. Turbopack registers each chunk by the `src` of the script that loaded it.
   An inline script has none, so hydration threw until each chunk was named
   explicitly.
2. The page's CSP is also carried inside the React payload, and React puts it
   back into the head on hydration as a second policy. Both policies are
   enforced, so a `file://` policy edited only in the meta tag is overridden.
3. Under `file://`, `'self'` admits any local file. The single file must drop
   `'self'` from `script-src`, which today's gate allows.
4. Two chunks contain `<!--` and `</script`, and one contains the literal
   `<head>`, `</body>` and CSP meta tag of the self-extracting page. Naive
   inlining breaks the HTML parser and misleads today's CSP gate.
5. The worker must come from a `blob:` URL, which needs `worker-src blob:` in
   place of `worker-src 'self'`.
6. The service worker, and with it the in-place file check, cannot exist on
   `file://`. The check currently tells a `file://` user to "reload once while
   online", which can never help.

The feature lost is passkeys. WebAuthn refused to run on `file://` (measured).

Signing needs no format change if the file is placed in `out/` before
`SHA256SUMS` is written. Updates cannot be detected by the file itself without
giving up `connect-src 'none'`, so the honest answer there is a visible version
and a plain link.

## Method

1. `npm ci`, then `npm run build` on `main`.
2. Opened `out/index.html` from `file://` as a baseline.
3. Probe pages (Appendix B) to measure single browser capabilities under the
   app's own CSP from `file://`.
4. A throwaway inliner (Appendix A) to build one file from `out/`, in several
   variants that each change one thing.
5. A Playwright spec (Appendix C) that drives the real UI from `file://`
   through an Argon2id encrypt, a reload and a decrypt, and a second spec that
   measures the longest gap between animation frames during a 256 MiB, t=10
   Argon2id derivation.
6. A second clean build (`rm -rf out .next && npm run build`) and the inliner
   run again, to compare bytes.
7. The same inliner against a `KEYMAKER_BASE_PATH=/Keymaker-v2` build, which is
   how `release.yml` builds.

None of the probe code is in the repository. It is reproduced in the
appendices so the numbers can be checked.

## Baseline

`out/index.html` opened from `file://` made 12 requests to root-absolute paths
such as `file:///_next/static/chunks/0yqdxqiidp7wp.js`, all of which failed with
`ERR_FILE_NOT_FOUND`. React never hydrated. That is the failure the README
already describes, now measured.

## Q1. Inlining

**Question.** Can every script, the stylesheet, the Argon2id WASM and the
crypto worker go into one file, and can the worker run without loosening
`worker-src`?

**Answer.** Everything fits in one file. The worker cannot run under the
current `worker-src 'self'`. It runs under `worker-src blob:`.

| Measurement | Result |
| --- | --- |
| Script chunks inlined | 18 (11 referenced by the page, 7 loaded lazily) |
| Inline scripts needing a hash | 29 (the 18 chunks, the page's existing inline scripts and the probe's worker shim) |
| Stylesheet | Inlined as one `<style>` block, 83,011 bytes before fonts |
| Fonts | 8 WOFF2 files, 165,340 bytes, inlined as `data:` URLs |
| Crypto worker | 292,308 bytes, carried in a `<script type="text/plain">` block |
| Single file | 2,613,220 bytes, 1,058,238 bytes after `gzip -9` |
| Hydration from `file://` | About 330 ms to the first working click |
| Argon2id round trip from `file://` | Passed (encrypt, reload, decrypt) |

How the worker was tested from `file://` with the app's CSP (Appendix B).

| Way of starting the worker | `worker-src 'self'` | `worker-src blob:` | `worker-src data:` |
| --- | --- | --- | --- |
| `new Worker('crypto-worker.js')` | Refused, origin `null` cannot read the file | Same | Same |
| `new Worker(blobURL)` | Refused by CSP | Runs | Refused by CSP |
| `new Worker('data:…')` | Refused by CSP | Refused by CSP | Runs |

`blob:` is the better of the two. A `data:` worker gets its own opaque origin
\[Inference\], and a `blob:` URL is created by the page from text the page's
own hashes already cover.

Responsiveness during a 256 MiB, t=10 Argon2id derivation (Appendix C).

| Build | Derivation and encrypt | Longest frame gap | Workers |
| --- | --- | --- | --- |
| Hosted export over `http://127.0.0.1` | 3,065 ms | 20 ms | `crypto-worker.js` |
| Single file, `worker-src blob:` | 3,163 ms | 19 ms | `blob:null/…` |
| Single file, base-path build, `worker-src blob:` | 3,413 ms | 26 ms | `blob:null/…` |
| Single file, `worker-src 'self'` (no worker) | 3,231 ms | 3,130 ms | none |

The last row is the regression the roadmap feared. Without the worker the tab
is frozen for the whole derivation. With `worker-src blob:` it matches the
hosted build.

**What had to change in the Next.js output.** These are the parts that make
this fragile across a Next.js upgrade.

- **Chunk registration.** Each chunk begins with
  `"object"==typeof document?document.currentScript:void 0`, and the runtime
  in `turbopack-*.js` reads `.src` from it. Inline, that is `null`, and
  hydration failed with `Cannot read properties of null (reading 'replace')`
  as each inlined chunk registered. Replacing that expression with the chunk's path string
  (`"static/chunks/<name>.js"`, which the runtime accepts) fixed it. 16 of the
  18 chunks contain the expression exactly once. The runtime chunk and
  `0cz1d0mv5g_q7.js` contain it zero times. A build gate must fail if any count is other
  than 0 or 1, or if the expression changes shape.
- **Parser escapes.** `2w5s0ig08r83z.js` contains `<!--` twice, `<script`
  once and `</script` once. `3f59deov-4q1z.js` contains `<script` and
  `</script` once each. Inlined unescaped, the first probe rendered 147,263
  characters of script as page text. Escaping `</script` and `<!--` as
  `\x3C/script` and `\x3C!--` fixed it. That escape is only safe inside string
  and regular expression literals, so the gate must prove it lands nowhere
  else \[Inference\].
- **Anchors.** The self-extracting page template inside `2w5s0ig08r83z.js`
  contains `<head>`, `</body>` and a full CSP meta tag. Any step that finds
  "the first `<head>`" after inlining finds the template. Anchors must be
  taken from the page before any chunk is inlined.
- **The worker URL.** `crypto-client.ts` builds
  `` `${base}/crypto-worker.js` ``. The probe replaced `window.Worker` with a
  wrapper. A real build should not do that. The client would take the worker
  source from the page and make the `blob:` URL itself.

**Not measured.** Firefox and WebKit. Whether Safari runs a `blob:` worker from
a `file://` page under this CSP, and whether Firefox gives each `file://` page
its own origin in a way that matters here, are open \[Unverified\]. CI has both
engines, so the Appendix C spec can answer this there.

## Q2. CSP

**Question.** Do `connect-src 'none'` and the KM-07 check still hold, and what
happens to the hashes?

**Answer.** The egress directives hold unchanged. Three other directives must
change, and `scripts/apply-csp-hashes.mjs` cannot gate the result as it stands.

What held (measured in every variant).

- `default-src 'none'`, `connect-src 'none'` and `form-action 'none'` stayed
  as they are. `fetch()` from the single file was refused by `connect-src`.
  The sealed status read "sealed · runs in this tab".
- `'wasm-unsafe-eval'` was enough for Argon2id, in the page and in the
  `blob:` worker.
- Large inline blocks are fine. A 3,000,000-byte inline script ran under its
  hash. The same script with one byte changed was refused.

What must change.

| Directive | Hosted today | Single file | Why |
| --- | --- | --- | --- |
| `script-src` | `'self' 'wasm-unsafe-eval'` and 11 hashes | `'wasm-unsafe-eval'` and 29 hashes, no `'self'` | See below |
| `worker-src` | `'self'` | `blob:` | Q1 |
| `font-src` | `'self'` | `data:` | A `data:` font was refused under `'self'` (measured) |
| `style-src` | `'self' 'unsafe-inline'` | `'unsafe-inline'` | Drop `'self'` for the same reason as `script-src` \[Inference\] |
| `img-src` | `'self' data:` | `data:` | Same |

**`'self'` on `file://` means the disk.** A page in `/tmp/probe/pages/sub/`
with `script-src 'self'` ran a script from its parent directory (measured).
After hydration the React payload asks for 10 chunk URLs and a stylesheet at
`file:///_next/…`. With `'self'` those were attempted as local file reads.
Without it they were refused by CSP before any read. \[Inference\] With
`'self'`, a file planted at that path on the user's machine would run inside
the page. The gate's allow-list, `ALLOWED_SCRIPT_SRC` in
`scripts/apply-csp-hashes.mjs`, accepts `'self'`. A single-file gate needs a
narrower list.

**The policy is in the page twice.** After hydration the hosted page has two
CSP meta tags in its head (measured on both the hosted export and the single
file). The second is the source policy from `src/app/layout.tsx`, re-inserted
from the React payload, with `'unsafe-inline'` and `worker-src 'self'`. Both
are enforced. On the hosted page that loosens nothing, because a request must
pass every policy \[Inference\]. On the single file it blocked the `blob:`
worker until the payload copy was rewritten too (measured). So the
single-file policy has to be the one in the source, chosen at build time,
not a post-build edit of the meta tag.

**The meta tag must come first.** A meta policy covers only what the parser
meets after it. A probe with an inline script before the meta tag ran it,
although the policy's only hash did not match (measured). In today's hosted
`index.html`, nine `<script src>` tags come before the meta tag. Those are
same-origin files that `'self'` would admit anyway \[Inference\]. Inlined in
place, they would run with no hash check at all. The single file must put the
meta tag first in `<head>`, and the gate must check that position.

**The gate reads the wrong tag.** `metaRe` in `apply-csp-hashes.mjs` takes the
first match in the file. In a single file, the self-extracting page's
template inside a chunk is a match. The first probe's report read a 184-byte
policy, which is the template's, not the page's (measured). The gate must
anchor on the first element of `<head>`.

**Hash churn.** Any change to any chunk changes its hash, as it does today.
That is the property working, not a cost. The gate already recomputes hashes
from the file, so no hash is ever typed by hand.

## Q3. No service worker

**Question.** What replaces the in-place check of the running files?

**Answer.** Nothing inside the page can replace it. The check moves outside
the page and is done once, before the file is carried. The page must say so.

- `navigator.serviceWorker.register()` failed with "The URL protocol of the
  current origin ('null') is not supported" (measured).
- The Cache API exists but no worker controls the page. The in-place check
  answered "No service worker is controlling this page yet, so it cannot tell
  which build is running. Reload once while online, then try again"
  (measured). On `file://` that advice can never work. If this is built, the
  check must detect `location.protocol === "file:"` and say that a single file
  is checked before it is opened, and how.
- The page cannot hash itself. Reading its own bytes needs a request, which
  `connect-src 'none'` refuses (measured). `document.documentElement.outerHTML`
  is the parsed DOM, not the file's bytes \[Inference\]. Embedding the file's
  own digest is circular, for the reason `next.config.js` already gives for
  the verify page.
- The check that does work is the existing one, run on the file before it
  goes onto the stick. With the file listed in the signed `SHA256SUMS` (Q4),
  `sha256sum -c --ignore-missing SHA256SUMS` in a directory holding only
  `keymaker.html` and the manifest printed `keymaker.html: OK` and exited 0
  (measured).

The "sealed" row is unaffected. It reads the page's own CSP, which works the
same on `file://`.

## Q4. Signing and verification

**Question.** How is one file signed, does it join the manifest or get its own
signature, and what does a tarball-bound signature bind to?

**Original proposal, superseded in the prototype.** Put the file inside
`out/` before `scripts/build-manifest.mjs` runs. It is then a line in
`SHA256SUMS`, and every existing signature covers it with no format change.

- `build-manifest.mjs` hashes every file in `out/` except the manifest and its
  signatures. A `keymaker.html` placed there is listed.
- The Sigstore signature is over `SHA256SUMS`, so it covers the file.
- The build attestation in `release.yml` attests `SHA256SUMS`, so it covers
  the file.
- The post-quantum release statement (`docs/PQ-RELEASE-SIGNATURE.md` 11.1)
  carries `sha256sums-sha256`, so it covers the file through the manifest. A
  separate asset outside the manifest would need a seventh line, and 11.1
  requires every v1 reader to reject a seventh line. Joining the manifest
  avoids a statement v2.
- The file also goes into the tarball, adding about 1 MB compressed
  \[Inference, from the 1,058,238-byte gzip measurement\].
- It can also be attached to the release as its own asset for download. The
  user then fetches `keymaker.html` and `SHA256SUMS` with its signature,
  checks the signature as `docs/VERIFYING.md` describes, and runs the
  one-line check above.

One build is enough. `release.yml` builds with `KEYMAKER_BASE_PATH=/Keymaker-v2`.
A single file made from that build also passed the round trip and kept the
worker (third row of the Q1 table). The file does not need a second build
without a base path, so it does not need a second reproducibility leg.

Hosting side effect. The deployed site would also serve `keymaker.html`.
`scripts/apply-build-id.mjs` precaches only `_next/static` files, so the
service worker would not cache it \[from the code, not measured\].

## Q5. Reproducibility

**Question.** Does a generated single file meet the byte-for-byte bar?

**Answer.** Yes, in this container.

- Two clean builds gave identical trees (`diff -r` found no difference).
  `out/SHA256SUMS` hashed to `d4512c82…b7b78` both times.
- The inliner run on each build gave the same file,
  sha256 `0d83bac1abfa90626bfe85067ad278043d88c6e58e135d7cc6165b2638a1e42d`.
- What makes it deterministic is order. Page scripts keep document order.
  Lazy chunks are appended sorted by name. Hashes are listed in document
  order. Fonts are encoded in the order the stylesheet names them.

**Not measured.** Two different machines. `release.yml`'s `verify-ci` legs
already rebuild on separate runners and compare `SHA256SUMS`. With the file
inside `out/`, that comparison covers it with no new job.

The file embeds the commit through `KEYMAKER_COMMIT` and the release channel
through `KEYMAKER_RELEASE_TAG`, as the hosted build does. Neither is a
timestamp, so neither breaks reproduction.

## Q6. Paths and updates

**Question.** Can the file avoid the base path, and how does someone learn
their copy is old?

**Paths.** The base path does not matter, but other root-absolute paths do.
They stay in the file and point at nothing on `file://`. Found in the built
chunks and page.

| Reference | Where | On `file://` |
| --- | --- | --- |
| `recovery/keym2.py`, `keym.py`, `requirements.txt`, `RECOVERY.md` | Recovery kit dialog, verify page | Dead links |
| `verify.html` | Footer link, command bar, `window.location.assign` | Dead, and the verify page is not in the file |
| `art-*.webp` (3 files) | Image `src` built in script | Broken images when shown |
| `logo.svg`, `manifest.json`, icons | Page head and payload | Inlined by the probe where they were in the HTML; the payload copies still point at disk |

Each needs a choice if this is built. The recovery kit can be carried as
downloads made from `blob:` URLs, or left out with a sentence saying where to
get it. The verify page's commands can move into the single file's own
"check this file" text. \[Inference\] A download from a `blob:` URL is not
governed by `connect-src`, so it fits the policy. Not tested.

**Updates.** The file cannot find out by itself that it is old. Asking
anything requires a request, and refusing every request is the property
KM-07 protects. A service worker is not available (Q3). So the options are
these.

1. Show the version, channel and commit in the file, as the hosted footer
   shows version and channel today. The commit is on the verify page, which
   the file does not carry, so it would move.
2. Show a plain link to the latest release. Following a link is a page change
   the user chooses, not a request from the page \[Inference\].
3. Optionally show the release date, taken from the tagged commit's date so
   the build stays reproducible. This is a product decision, not something a
   measurement can settle.

## Other findings

- **Passkeys do not work on `file://`.** `navigator.credentials.get` with a
  public-key request failed with "Public-key credentials are only available to
  HTTPS origins with valid certificates, HTTP origins that fall under
  'localhost', or pages served from an extension" (measured). The single file
  must hide or explain the passkey option. A container with a passkey slot
  made elsewhere would still open with its password or shares \[Inference\].
- **What does work on `file://` in Chromium.** `isSecureContext` is `true`,
  `crypto.subtle` is present in the page and in a `blob:` worker, and
  `localStorage` reads back what it wrote (all measured).
- **Two items on the hosted build, outside 10.1.** The second CSP meta tag
  after hydration, and the nine scripts before the meta tag, both described
  under Q2. Neither loosens the hosted policy as far as this note could tell
  \[Inference\]. They are recorded so the owner can decide whether either
  deserves its own roadmap line.

## Still open

| Item | Why it is open | How to close it |
| --- | --- | --- |
| Firefox and WebKit from `file://` | Not installed in the measuring container | Run the Appendix C spec in CI on all three engines |
| Windows and macOS file paths, removable drives | Only Linux paths were tested | Open the file from a USB drive on each system |
| Low-end hardware | Timings above are from one cloud container | Repeat the Q1 responsiveness spec on a slow laptop |
| Mobile browsers | Opening a local HTML file on a phone is outside the intended use | Owner to decide whether it is in scope |

## If the owner says go

Not a plan, but the gates the measurements say a build would need. Each must
be shown to fail when what it guards is removed, per the house rule.

1. The CSP meta tag is the first element of `<head>`.
2. `script-src` holds only `'wasm-unsafe-eval'` and hashes, with no `'self'`.
   `worker-src` is exactly `blob:`. `default-src`, `connect-src` and
   `form-action` are `'none'`.
3. Every CSP in the file, the meta tag and the payload copy, is the same
   policy.
4. Every inline executable script matches a hash, and no hash is unused.
5. No `<script src>`, no `<link rel=stylesheet>` and no `url()` points outside
   the file.
6. Each chunk's registration expression appears zero or one times, in the
   expected shape.
7. The escape of `</script` and `<!--` changes no byte outside a string or
   regular expression literal.
8. The pinned Argon2id blob is present (extend `check-argon2-blob.mjs`).
9. A browser test from `file://` that encrypts, reloads and decrypts, asserts
   a `blob:` worker ran, and asserts a frame gap under a bound during a
   maximum-cost derivation.
10. A browser test from `file://` that a script placed beside the file is not
    run.
11. `keymaker.html` is listed in `SHA256SUMS` and is the same on every
    `verify-ci` leg.

## Appendix A. The probe inliner

Throwaway code, written only to measure. It edits the built output in ways a
real build should do in the source instead (see Q1 and Q2).

```js
// usage: node inline.mjs <outDir> <dest.html> [--no-self] [--no-blob] [--no-shim] [--keep-payload-csp]
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
const [OUT, DEST, ...flags] = process.argv.slice(2);
const noBlob = flags.includes('--no-blob'), noShim = flags.includes('--no-shim');
let html = readFileSync(join(OUT, 'index.html'), 'utf8');
let ORIGINAL_POLICY;
// Anchors are taken before any chunk is inlined, because chunks contain '<head>' and '</body>'.
if (html.split('<head>').length !== 2 || html.split('</body>').length !== 2) throw new Error('anchor not unique');
html = html.replace('<head>', '<head>__HEAD_INSERT__').replace('</body>', '__BODY_END__</body>');
html = html.replace(/(<meta http-equiv="Content-Security-Policy" content=")([^"]*)(")/, (_, a, p, c) => { ORIGINAL_POLICY = p; return a + '__KEYMAKER_CSP__' + c; });
const esc = (js) => js.replace(/<\/script/gi, '\\x3C/script').replace(/<!--/g, '\\x3C!--');
const chunkDir = join(OUT, '_next/static/chunks');
const used = new Set();
// Turbopack registers a chunk by document.currentScript.src. An inline script has none.
const CS = '"object"==typeof document?document.currentScript:void 0';
const named = (name, js) => { if (js.split(CS).length - 1 > 1) throw new Error('ambiguous ' + name); return js.replace(CS, () => JSON.stringify('static/chunks/' + name)); };
// 1. External scripts become inline, in document order.
html = html.replace(/<script\b([^>]*)\bsrc="(\/_next\/static\/chunks\/[^"]+\.js)"([^>]*)><\/script>/g, (_, a, src) => {
  used.add(src.split('/').pop());
  return `<script>${esc(named(src.split('/').pop(), readFileSync(join(OUT, src), 'utf8')))}</script>`;
});
// 2. Preloads dropped. The stylesheet becomes <style>, with fonts as data: URLs.
html = html.replace(/<link rel="preload"[^>]*\/_next\/static\/[^>]*>/g, '');
html = html.replace(/<link rel="stylesheet" href="(\/_next\/static\/chunks\/[^"]+\.css)"[^>]*>/g, (_, href) => {
  const css = readFileSync(join(OUT, href), 'utf8').replace(/url\(\.\.\/media\/([^)]+)\)/g, (_, f) =>
    `url(data:font/woff2;base64,${readFileSync(join(OUT, '_next/static/media', f)).toString('base64')})`);
  return `<style>${css}</style>`;
});
// 3. Lazy chunks appended, sorted by name.
const rest = readdirSync(chunkDir).filter((f) => f.endsWith('.js') && !used.has(f)).sort();
html = html.replace('__BODY_END__', () => rest.map((f) => `<script>${esc(named(f, readFileSync(join(chunkDir, f), 'utf8')))}</script>`).join(''));
// 4. Worker shim. A real build would do this in crypto-client.ts instead.
const workerSrc = readFileSync(join(OUT, 'crypto-worker.js'), 'utf8');
const shim = `(function(){var W=window.Worker;var src=document.getElementById('keymaker-worker-src').textContent;window.Worker=function(u,o){if(String(u).endsWith('/crypto-worker.js'))u=URL.createObjectURL(new Blob([src],{type:'text/javascript'}));return new W(u,o)};window.Worker.prototype=W.prototype;})();`;
const shimTags = noShim ? '' : `<script type="text/plain" id="keymaker-worker-src">${esc(workerSrc)}</script><script>${shim}</script>`;
// 5. Images in the HTML become data: URLs.
const mime = { svg: 'image/svg+xml', png: 'image/png', webp: 'image/webp', ico: 'image/x-icon' };
html = html.replace(/(src|href)="\/([a-z0-9-]+\.(svg|png|webp|ico))"/g, (_, attr, f, ext) => `${attr}="data:${mime[ext]};base64,${readFileSync(join(OUT, f)).toString('base64')}"`);
// 6. The CSP meta tag moves to the first element of <head>.
const metaTag = html.match(/<meta http-equiv="Content-Security-Policy" content="__KEYMAKER_CSP__"\/?>/)[0];
html = html.replace(metaTag, '').replace('__HEAD_INSERT__', () => metaTag + shimTags);
// 7. The payload's copy of the policy, which React re-inserts on hydration.
if (!flags.includes('--keep-payload-csp')) {
  if (!noBlob) html = html.split("worker-src 'self'").join('worker-src blob:');
  html = html.split("font-src 'self'").join('font-src data:');
}
// 8. Hashes recomputed from the file.
const hashes = [];
for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
  if (!m[2] || /\bsrc=/.test(m[1]) || /type="(?!text\/javascript)[^"]+"/.test(m[1])) continue;
  hashes.push(`'sha256-${createHash('sha256').update(m[2], 'utf8').digest('base64')}'`);
}
html = html.replace('__KEYMAKER_CSP__', () => {
  let p = ORIGINAL_POLICY.replace(/&#x27;/g, "'").replace(/&amp;/g, '&');
  p = p.replace(/script-src [^;]*/, `script-src ${flags.includes('--no-self') ? '' : "'self' "}'wasm-unsafe-eval' ${[...new Set(hashes)].join(' ')}`);
  if (!noBlob) p = p.replace(/worker-src [^;]*/, 'worker-src blob:');
  return p.replace(/font-src [^;]*/, 'font-src data:');
});
writeFileSync(DEST, html);
console.log(Buffer.byteLength(html), createHash('sha256').update(html).digest('hex'));
```

The figures in this note are for `--no-self` unless a row says otherwise. For
the base-path build, the three path patterns gain the `/Keymaker-v2` prefix
and the file reads strip it.

## Appendix B. Capability probes

Each probe page carried the app's CSP with one directive varied, and logged
its result. What each measured.

| Probe | Result in Chromium 158 from `file://` |
| --- | --- |
| `location.protocol`, `self.origin` | `file:`, `null` |
| `isSecureContext`, `typeof crypto.subtle` | `true`, `object` |
| `localStorage` write then read | Read back the value |
| `new Worker('w.js')` beside the page | `SecurityError`, origin `null` cannot access the script |
| `blob:` worker under `worker-src 'self'` / `blob:` | Refused / runs |
| `data:` worker under `worker-src 'self'` / `data:` | Refused / runs |
| `navigator.serviceWorker.register` | `TypeError`, protocol of origin `null` not supported |
| `navigator.credentials.get` (public key) | `SecurityError`, HTTPS or localhost only |
| `fetch()` of a file beside the page | Refused by `connect-src 'none'` |
| `<script src="ext.js">` under `script-src 'self'` | Runs, also from the parent directory |
| The same with `'self'` removed | Refused by CSP |
| `<script src="/ext.js">` | Resolves to `file:///ext.js` |
| 3,000,000-byte inline script under its hash | Runs |
| The same script, one byte changed | Refused |
| Inline script before the CSP meta tag | Runs despite a non-matching hash |
| WOFF2 `data:` font under `font-src 'self'` / `data:` | Refused / loads |

## Appendix C. The browser specs

Run with a Playwright config whose only project is Chromium and which starts
no web server.

```ts
// Round trip from file://. VARIANTS names files in the probe output directory.
for (const variant of (process.env.VARIANTS ?? "keymaker").split(",")) {
  test(`file:// ${variant}`, async ({ page }) => {
    const workers: string[] = [];
    page.on("worker", (w) => workers.push(w.url()));
    await page.addInitScript(() => { try { localStorage.setItem("keymaker.guided", "off"); } catch {} });
    await page.goto(`file://${DIR}/${variant}.html`);
    await useTextMode(page);
    await selectCrypto(page, "argon2id", "aes");
    const container = await encryptText(page, "single-file probe", STRONG_PASSWORD);
    await page.reload();
    expect(await decryptText(page, container, STRONG_PASSWORD)).toBe("single-file probe");
  });
}

// Responsiveness: the longest gap between animation frames while a
// 256 MiB, t=10 Argon2id derivation runs.
await page.evaluate(() => {
  (window as any).__gap = 0;
  let last = performance.now();
  const tick = () => { const n = performance.now(); (window as any).__gap = Math.max((window as any).__gap, n - last); last = n; requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
});
```

`useTextMode`, `selectCrypto`, `encryptText`, `decryptText` and
`STRONG_PASSWORD` are the existing helpers in `tests/browser/helpers.ts`. The
memory and time sliders were set the way `tests/browser/worker.spec.ts` sets
them.
