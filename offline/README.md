# Phase 10.1 · Keymaker Offline

Local desktop prototype based on v2.6.0 at `786301179e41852c1ddcde6e7628e56ff083e219`.
Use public synthetic samples and disposable passwords only. The KDF, ciphers,
container format and release workflow are unchanged.

## Build and repeat

Use the repository's locked Node dependencies, installed Playwright engines and
the Python dependencies in `reference/requirements.txt`. Run from the project
root. Set PLAYWRIGHT_BROWSERS_PATH if your installed engines are outside the
default cache. Build from a clean checkout so the embedded revision identifies
the source you are testing.

```sh
export KEYMAKER_BUILD_ID="$(git rev-parse HEAD)"
npm run typecheck
npm run build:offline
node offline/release.mjs check offline/dist "$KEYMAKER_BUILD_ID"
(cd offline/dist && shasum -a 256 -c SHA256SUMS)
npm run test:offline-release
npm run test:offline
python3 -B offline/compare.py
python3 -B offline/check_ui_test.py
npm run test:offline-ui
```

`npm run test:offline` runs `offline/flow.mjs` and `offline/controls.mjs`.
The flow includes [startup controls](startup.mjs) for the [Phase 10.2
self-tests](../docs/design/STARTUP-SELF-TESTS.md). Each browser must wait
for both sets of checks, refuse altered cryptographic results, and reject
missing and incomplete reports. The controls change browser behavior only
in test contexts. The backup and restoration runs start in fresh contexts.
The reports record the actual vector IDs and timings for both the page and
the workers.

All three engines must pass the same checks. Running again replaces the
synthetic files and reports under `offline/evidence/`. Fresh encryption
produces new ciphertext. Run the Python check against those same files.

To add a second Playwright-compatible Firefox installed locally, export
`KEYMAKER_EXTRA_FIREFOX` with its absolute executable path before both the
browser suite and the Python comparison. Both run all three default engines
plus the additional one. A duplicate binary, duplicate version or incompatible
executable fails the run. Use only an independently trusted installation.

## Standalone seed and privacy checks

`npm run test:offline-ui` checks the existing unsigned HTML and manifest
against `KEYMAKER_BUILD_ID` before and after the run. It uses the three
pinned Playwright engines, without a web server or a hosted build. HTTP(S)
routes are blocked. Chromium and Firefox also use offline emulation.
Each seed entry, SeedQR and session privacy test must pass on the first
attempt in every engine. The camera and clipboard are simulated.

In each browser, the touch picker and an exported and reimported PNG
produce separate synthetic backups. The browser hashes the actual file
selected for verification and again for recovery. Verification must
produce no download or plaintext output. A new browser context restores
the saved file. The Python reference reader opens that same download,
compares all bytes with the browser output and a fixed public sample,
then rejects an incorrect password and a one-bit change.

The runner uses fresh temporary directories and removes the synthetic
downloads on exit. Only a successful run writes a passing summary to
`offline/evidence/offline-ui.json`. The workflow does not upload this
evidence. The tests in `offline/check_ui_test.py` exercise the checks on
incomplete and inconsistent results. Physical device testing remains separate.

## Candidate checks and future signing

The [offline workflow](../.github/workflows/offline.yml) runs on pull requests,
manual dispatch or a direct workflow call. It grants read access to contents.
Three independent builds use Node 22, Node 22 in a spaced Unicode path and
Node 24. The comparison job runs the same release checks before opening any
HTML. Browser tests use the agreed downloaded bytes. The workflow compares
those files again after the Python checks. The copies expire after one day.
The hosted build, deployment and release workflows stay separate.

To repeat the comparison locally, put the two files from each clean build
under separate directories named `copies/offline-primary`,
`copies/offline-spaced` and `copies/offline-alternate`. Build from the same
source with the same lockfile and revision. The destination must be new.

```sh
node offline/release.mjs stage copies "$KEYMAKER_BUILD_ID" candidate
node offline/release.mjs check candidate "$KEYMAKER_BUILD_ID"
```

The app version and full source revision are part of the HTML. The only
accepted manifest is the lowercase SHA-256 digest, two spaces, `keymaker.html`
and one LF. All three copies must agree, including the HTML itself. Empty,
linked, extra or missing files, stale signatures and reused candidate
directories fail the checks. The agreement check relies on independent CI
jobs for provenance. Copying a directory three times can only test the logic.

**No release asset is enabled.** The rehearsal uses an ephemeral in-memory
test key and simulated certificate fields. It never obtains an identity or
contacts Sigstore. This proves the refusal paths, not certificate issuance.

For future release integration, have `release.yml` require the offline workflow
alongside the existing tag, ancestry and verification checks. In a separate
clean signing job on that same run, fetch the three artifacts by exact names,
disable install scripts and caching, stage them again to a fresh `out` and run
`node scripts/verify-manifest.mjs --files-only`. That job must have no hosted
export. Only then may the existing OIDC-only `scripts/sign-manifest.mjs` sign
the dedicated manifest. Require the offline verifier to pass before packaging.
Keep the three files together in a distinct versioned offline archive to avoid
colliding with hosted release filenames. Recheck the extracted archive and
attest its exact bytes. The hosted tarball's signatures do not cover this file.

When signed files exist, verify from a trusted source checkout for the expected
tag. Supply the tag and commit independently of the candidate. The verifier
expects `keymaker.html`, `SHA256SUMS` and `SHA256SUMS.sigstore` in that directory.

```sh
node offline/release.mjs verify candidate "$KEYMAKER_BUILD_ID" "$EXPECTED_TAG"
```

The verifier requires the exact repository release workflow identity for the
tag, the GitHub Actions issuer and a signature over those manifest bytes. It
rejects attestations in place of message signatures. Sigstore verification
may require connectivity for trust material. Verify before moving the file
to a disconnected device and recheck its independently retained digest there.
The unsigned prototype fails this release command by design.

## What the file contains

The same Home component, SelfTestGate, guided file flow, circuit, worker
and four recovery-kit files are built from source. The page uses esbuild
directly. There are no Next chunks, registration rewrites, hydration data,
second policy, service worker or automatic update checks. The hosted
asset module always exports null. The alternate build resolves that one
module at compile time. The worker bytes are inside the hashed executable
and the worker uses a page-scoped Blob URL. Both realms run the existing
self-tests. Inputs stay unavailable until the worker answers with its build
identifier and successful checks. Offline crypto operations require the
proven worker even after interruption.

The head starts with the policy. The build checks its exact value against the
executable hash, strict resource list and module pin in the existing Argon2
checker. esbuild escapes closing script tags. The builder uses the TypeScript
parser to handle comment markers inside string literals. It fails on residual
delimiters. The only CSS URLs are inline fonts. Page images and recovery
downloads come from embedded bytes. The Offline build panel explains the
local checksum and limitations. Passkeys are unavailable here. A user can
follow clearly labeled online links manually.

## Verification and recovery

Open the checked HTML directly in a standalone desktop browser window
without a server. Drop a synthetic file, set a dummy passphrase, review and choose
**Encrypt & save**. Choose **Verify saved backup** and select the actual
download. The reader authenticates it, discards the contents and compares
the encrypted SHA-256 with the one from this session. No plaintext
download occurs at this step.

Close the session. Open the same HTML in a fresh profile, choose **Decrypt**,
select the saved backup again and leave **Verify only** off. Enter the
same dummy passphrase and choose **Decrypt File**. Compare the new download
against the original. The independent reader checks the same encrypted file
and compares every plaintext byte.

## Release blockers and scope

* **Firefox 142.0.1 under Playwright on macOS** previously executed a harmless
  local script deliberately referenced in a changed copy of the HTML. The
  original HTML has no such reference. The sole hashed script now runs
  immediately after the policy and charset. It installs a synchronous
  `beforescriptexecute` listener that cancels later scripts in this Firefox
  build. After parsing, the app checks the script count and identity before
  loading the workspace or starting its worker.
* The marker must run in a separate positive control. In four altered copies
  (ordinary, deferred and async scripts in the head, plus a body script), it
  must never run. All four must refuse startup without any inputs or workers.
  The tests observe Firefox cancellation and Chromium and WebKit CSP blocks.
  A separate changed inline script must fail its hash check on all engines.
* The Firefox event is nonstandard. The local-file CSP behavior in Firefox
  remains unchanged. Repeat these controls on target browser versions before
  considering distribution. The guard cannot protect against earlier code,
  replacement of the guard itself or a substituted document.
* The checksum is local and unsigned. Compare with a separately trusted
  value before opening. The page cannot authenticate itself. Testing on the
  target CI runners passed [for PR #384](https://github.com/404SecNotFound/Keymaker-v2/actions/runs/49774417180).
  Real signature verification and release review remain open.
* Playwright WebKit offline emulation blocked file navigation and local file
  reads. WebKit used blocked HTTP(S) routes from before navigation instead.
  Chromium and Firefox also used offline emulation. These are desktop tests,
  with no claim about physical disconnection, removable media, Windows,
  low-memory laptops, native mobile browsers or every secondary tool.
* The desktop measurements cover the normal guided file path and a text
  stress test at 256 MiB and ten Argon2id passes. A valid matching file
  does not establish freshness or authorship. No changes are made to
  the production release.
