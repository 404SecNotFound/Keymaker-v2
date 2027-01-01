# Phase 10.1 · Keymaker Offline

Local desktop prototype based on v2.6.0 at `786301179e41852c1ddcde6e7628e56ff083e219`.
Use public synthetic samples and disposable passwords only. The KDF, ciphers,
and container format are unchanged. Offline signing requires a manual opt-in.

## Build and repeat

Use Node 24.15.0 or later in the 24.x line for the signing rehearsal.
Record `node --version` and install with `npm ci --engine-strict` in a fresh
checkout. Stop on incompatible dependencies. For the signing job, also
disable lifecycle scripts with `--ignore-scripts`. Use GNU tar or bsdtar, installed Playwright engines and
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

### Repeat with two Firefox versions

The offline workflow adds another Firefox to **both** browser suites. The
root lockfile still selects the usual three browsers. A separate test-only
lockfile selects the additional binary. Dependabot checks the exact
`playwright-core` pin in `/offline/firefox` weekly in a separate npm job.
From the repository root, before the
browser commands above, run the following in the same shell. This preparation
requires connectivity or cached packages and browsers.

```sh
npm ci --prefix offline/firefox --ignore-scripts --no-audit --no-fund
extra_cache="$PWD/offline/evidence/additional"
PLAYWRIGHT_BROWSERS_PATH="$extra_cache" node offline/firefox/node_modules/playwright-core/cli.js install firefox
extra=$(PLAYWRIGHT_BROWSERS_PATH="$extra_cache" node -p "require('./offline/firefox/node_modules/playwright-core').firefox.executablePath()")
test -x "$extra" && export KEYMAKER_EXTRA_FIREFOX="$extra"
```

You can also set `KEYMAKER_EXTRA_FIREFOX` to an independently trusted
Playwright-compatible Firefox executable. Keep this variable set for the
Python comparison. The checks reject duplicates and require distinct
browser versions. Without this variable a local run covers only the three
default browsers. CI requires the extra executable.

## Standalone seed and privacy checks

`npm run test:offline-ui` checks the existing unsigned HTML and manifest
against `KEYMAKER_BUILD_ID` before and after the run. It copies only
`keymaker.html` into a new directory with spaces, Unicode, `%` and `#`
in its name. Before each navigation the runner checks the copy against
the original digest and rejects links or neighboring files. Both the
verification and fresh recovery sessions must open that copy. The runner
checks the copy again after the browsers finish. This exercises a local
transfer without establishing that physical removable media work.

It uses the configured browsers without a web server or a hosted build. HTTP(S)
routes are blocked. Chromium and Firefox also use offline emulation.
Every test for seed entry, SeedQR, session privacy, device rehearsal and
the emergency checklist must pass on the first attempt in every engine.

The device rehearsal checks the downloaded public sample in a clean session.
It checks that verification and restore are separate worker requests and that
leaving Recovery or wiping the session discards pending file reads. Late
worker replies cannot mark a new rehearsal complete. The emergency checklist
tests cover keyboard navigation, isolation of the printable sheet from a
filled draft and recovery after a print dialog error. They simulate the print
dialog and do not test a physical printer.

The camera and clipboard are simulated. The [privacy profiles](../docs/design/SESSION-PRIVACY.md)
are exercised with a virtual clock, including a clock rollback, suspension,
a refused clear, a delayed copy, a profile change and a restored page. The session checks request a
leave warning for an unsaved backup and for one-time shares after a file
download. They test event cancellation. A physical browser may suppress
the prompt.

If startup stalls, the runner reports the last observed stage and any
worker start, page error, crash or close it observed. It keeps these labels
outside the page so reporting a timeout does not require another response
from the browser. A worker start alone does not establish a successful
self-test. A visible refusal fails immediately. For a self-test refusal,
the runner reports the page or worker and the first published check ID
or report validation label. Unrecognised labels become “unknown”. The
diagnostic omits page text, error messages, input values and screenshots.

In each browser, the touch picker, an exported and reimported Standard PNG
and a confirmed Compact SeedQR produce separate synthetic backups.
The browser hashes the actual file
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
Three independent builds use Node 22.22.2 or newer in the 22.x line
twice, once in a spaced Unicode path, and Node 24.15.0 or newer in the 24.x
line. The comparison and signing jobs use the same 24.x range. The comparison job runs the same release checks before opening any
HTML. The [archive rehearsal](archive-rehearsal.mjs) packs and recovers
the agreed build. Both browser suites use the recovered files. The workflow
compares them with the original build before and after testing. The copies
expire after one day.
The hosted build, deployment and release workflows stay separate.

To repeat the comparison locally, put the two files from each clean build
under separate directories named `copies/offline-primary`,
`copies/offline-spaced` and `copies/offline-alternate`. Build from the same
source with the same lockfile and revision. The destination must be new.

```sh
node offline/release.mjs stage copies "$KEYMAKER_BUILD_ID" agreed
node offline/archive-rehearsal.mjs agreed "$KEYMAKER_BUILD_ID" offline/dist
cmp agreed/keymaker.html offline/dist/keymaker.html
cmp agreed/SHA256SUMS offline/dist/SHA256SUMS
```

Use a separate clean checkout for this comparison. Both `agreed` and
`offline/dist` must be absent at the start. After installing dependencies,
run `npm run build:worker` and `node scripts/build-recovery-kit.mjs` to prepare
the reference files. Resume the commands above at `npm run test:offline-release`
without rebuilding the HTML. Repeat both `cmp` commands afterwards.

The app version and full source revision are part of the HTML. The only
accepted manifest is the lowercase SHA-256 digest, two spaces, `keymaker.html`
and one LF. All three copies must agree, including the HTML itself. Empty,
linked, extra or missing files, stale signatures and reused candidate
directories fail the checks. The agreement check relies on independent CI
jobs for provenance. Copying a directory three times can only test the logic.

**No release asset is enabled.** The rehearsal uses an ephemeral in-memory
test key and simulated certificate fields. It never obtains an identity or
contacts Sigstore. This proves the refusal paths, not certificate issuance.

### Manual signing candidate

**A live candidate creates public signature and attestation records.**
The [release workflow](../.github/workflows/release.yml) has an optional
`offline_candidate` input. It defaults to false. Ordinary tag pushes and
manual runs with both offline inputs unset still use the hosted release path.
The candidate also requires `offline_expected_commit`, the full 40-character
lowercase commit ID from the independently reviewed merge. Entering this ID
without enabling candidate mode stops the run before hosted publication. Never
create a tag just to test the candidate. A tag push can publish a release.

Before considering a manual run, use a trusted, reviewed checkout for the
intended release and a trusted GitHub CLI on a connected machine. Obtain
the full expected commit from the reviewed merge independently of the tag.
Check the **existing** tag without triggering a workflow.

```sh
node offline/preflight.mjs "$EXPECTED_TAG" "$KEYMAKER_BUILD_ID"
```

This runs the local release gate and issues only GitHub API GET requests.
It checks the annotated tag's direct target, main ancestry and version.
The release and offline workflow files and package.json at that commit
must match the reviewed local files byte for byte. It reads the tag again
at the end. The published v2.6.0 tag predates candidate mode and fails
this check. Stop on any error. Do not move an existing tag.

A pass describes the checked ref at that moment. It does not lock the tag,
run the release suites, authorize signing or verify an archive. If a manual
candidate is separately approved, supply the same reviewed ID. The workflow
compares it with the event commit, checkout and annotated target during
preflight. It repeats those checks immediately before signing and requires
the same annotation object, even if a new annotation names the same commit.
Missing metadata stops the run. These checks cannot lock the ref or establish
who approved the supplied ID. Keep release tags protected against changes.

Only a manual run with the input enabled on an eligible annotated release
tag in the upstream repository selects the candidate. The tagged commit
must contain this workflow and pass the version and main ancestry checks.
This run skips the hosted build, signing and publication chain. The candidate
job requires all four normal suites and the offline workflow on the same
revision. It downloads the three named builds again on a clean runner,
compares them in a fresh `out` and checks the dedicated manifest before
calling the existing OIDC signer. Dependency caching and lifecycle scripts
are disabled on that runner.

The job checks the signature and archive round trip, attests the archive
alone, then uses the consumer's `recover` command to check provenance and
compare every recovered byte. A missing or unavailable attestation fails
the job. No signed archive is uploaded or attached to a release. The job
logs the verified archive and HTML digests. The hosted signatures do not
cover the standalone file. The page retains its prototype warning.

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

## Offline archive rehearsal

**Test only.** The read-only workflow compares all three archive members
with the system tar reader and the original bytes. Only the recovered HTML
and manifest go into a new browser test directory. Each guided file run
copies the HTML alone into a fresh directory and checks its SHA-256 before
every navigation and again at the end. Python checks the transfer digest,
distinct saved files, zero verification downloads, exact plaintext recovery,
wrong passwords and a one-bit change to each saved backup.

The rehearsal uses the packer's digest in a simulated GitHub CLI response.
It exercises the same recovery checks without contacting GitHub. This gives
no evidence of who published the archive. The test key, simulated signature
and package are temporary.

For the packaging controls alone, run `npm run test:offline-release` after building.
The tests use a disposable Ed25519 key in memory and simulated signer
details. They pack two copies, compare them to an independent test writer,
unpack into a new directory and verify all three recovered files. They also
replace inputs during verification to check that the output comes from the
verified bytes. No package or signature is retained by the tests.

The [archive tool](archive.mjs) keeps the standalone build separate from
the hosted site. Including it in the hosted manifest would also put a
second app on the site. The proposed `keymaker-offline-vX.Y.Z.tar` has
exactly three regular files under a directory of the same stem. In order,
they are `keymaker.html`, `SHA256SUMS` and `SHA256SUMS.sigstore`. The
uncompressed ustar representation has fixed permissions, zero timestamps
and owners, and two final zero blocks. The same three inputs give identical
bytes. A fresh signature changes the bundle and the archive digest.

The [existing tar reader](../scripts/release-tarball.mjs) reads bounded
bytes in memory. The tool checks the exact paths, order, headers, padding
and end of file by comparing a fresh encoding. It rejects malformed
archives, links, duplicate names, extra entries, alternate encodings and
reused destinations. Only fixed local filenames are written. Test cases
also supply the digest of each altered archive so the checks inside the
archive must reject the changes themselves.

### Future signed files

The commands below require a real signed offline manifest. The CLI has
no switch for the simulated verifier. Use a trusted checkout for the
expected tag, a private working directory and trusted parent directories.
Set `KEYMAKER_BUILD_ID` to the expected full commit and `EXPECTED_TAG`
to the exact release tag. In a future signing job, use an existing output
directory separate from the three signed files in `candidate`.

```sh
node offline/archive.mjs pack candidate "$KEYMAKER_BUILD_ID" "$EXPECTED_TAG" packages
```

The command verifies the manifest signature, checks the archive with
the repository reader and compares the saved bytes. Before publication
the signing job would need to verify the round trip against its recorded
digest and attest the exact archive as the sole subject, using the basename
shown above by the packer. Neither the hosted archive's attestation nor its
post-quantum statement covers the offline package.

### Check provenance before transferring a future release

**There is no signed standalone release yet.** Use a connected preparation
machine with a trusted checkout, locked dependencies and a trusted GitHub CLI.
Determine the tag and full 40-character source commit independently of the
download. Use only a public release archive here. The lookup sends its
digest to GitHub. Keep private backups and seed data off this machine.

```sh
node offline/archive.mjs recover "keymaker-offline-$EXPECTED_TAG.tar" "$KEYMAKER_BUILD_ID" "$EXPECTED_TAG" recovered
```

The command calls [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify)
on a bounded, private copy. It requires the Keymaker repository on GitHub,
the Actions issuer, the exact release workflow identity and tag ref, the
expected commit for both source and signer, a GitHub-hosted runner and
SLSA v1 provenance. A verified statement must name only this versioned
offline tar and match its SHA-256. The tool then rechecks that digest and
verifies the manifest signature and HTML before writing the recovered files.
The two signatures share trust infrastructure. Neither proves that the
published source reproduces the file.

Stop if verification fails. Missing tools, unsupported flags, unavailable
provenance and unexpected output all block recovery. The lower-level
`unpack` command below is for a separately verified archive digest only.
Computing a checksum from the download itself cannot establish that value.

```sh
node offline/archive.mjs unpack "keymaker-offline-$EXPECTED_TAG.tar" "$KEYMAKER_BUILD_ID" "$EXPECTED_TAG" "$TRUSTED_TAR_SHA256" recovered
node offline/release.mjs verify recovered "$KEYMAKER_BUILD_ID" "$EXPECTED_TAG"
```

The tool checks the expected archive digest, structure, HTML, manifest,
tag, revision and signature before creating `recovered`. It reads back
each output file and compares the bytes. On any error, including a partial
write, discard the attempt. Only move the checked HTML to the destination
machine after successful verification. Physical transfer, live Sigstore
verification and attestation remain untested.

### Recheck the copy on a disconnected computer

On the preparation machine, record the **HTML** SHA-256 from the successfully
verified manifest separately from the transfer medium. The archive has a
different digest. Copy only `keymaker.html` into a new, empty local folder on
the destination computer. Disconnect the medium. Before opening the file,
use a trusted tool on the destination to hash its raw bytes.

| System | Command from the folder containing the copy |
| --- | --- |
| macOS | `shasum -a 256 ./keymaker.html` |
| Linux | `sha256sum ./keymaker.html` |
| Windows PowerShell | `Get-FileHash -Algorithm SHA256 -LiteralPath .\keymaker.html` |

Compare all 64 hexadecimal digits with the separately retained digest.
Letter case does not matter. Stop if the digest differs, the check fails,
or the expected digest is unavailable. A checksum supplied alongside the
copy cannot establish its origin. Until a signed standalone release exists,
use only synthetic samples in these rehearsals.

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

## Checking the layout before startup

In a deliberately changed copy, Firefox 159.0 under Playwright on macOS ran
the harmless local marker even though startup then refused the file.
Firefox 142.0.1 cancelled that marker through
[`beforescriptexecute`](https://developer.mozilla.org/en-US/docs/Web/API/Document/beforescriptexecute_event).
The event is nonstandard and remains supplemental.

The [first script](entry.ts) runs immediately after the policy and charset.
During parsing, one fixed [`document.write`](https://developer.mozilla.org/en-US/docs/Web/API/Document/write)
call opens a `noscript` element. With scripting enabled the parser treats
the rest of this document as text. No file data goes into that call.
The build rejects a closing delimiter and embeds the SHA-256 of the expected
text in the CSP-hashed script. The page checks the structure and digest
before creating any inputs or worker. It copies only the checked stylesheet
as text and creates the fixed presentation elements with DOM APIs. It
never interprets the captured string as HTML. With scripting disabled or
the entry script blocked, the static fallback explains why startup stopped.

[Controls](controls.mjs) first require the marker to run on a separate test
page. Ordinary, deferred, async, body and immediately post-entry additions
must stay in the captured text, without a live script element, marker
effect, input or worker. The tests also change the title, suppress the
parser write on the unmodified file, and change the executable. Each
must prevent the workspace from starting.

The image controls select Docs, Recovery, Workspace and Encrypt in turn.
They scroll the illustration into view so that lazy loading can start,
require a successful decode and check its exact data URL against the
corresponding source file. Every visible image must still be embedded
and have a positive natural width.

## Release blockers and scope

* The parser write is a deprecated, timing-sensitive API. Test it again in
  target browsers. An ignored write blocks Keymaker startup but cannot
  guarantee that the browser will keep other markup inert. Earlier code,
  an early end to the text region, a changed policy or a replacement file
  are outside the protection this check can establish. The digest covers
  parsed text, which can normalize line endings. Always check the raw
  file externally before opening it.
* The checksum is local and unsigned. Compare with a separately trusted
  value before opening. The page cannot authenticate itself. The earlier
  [three-browser CI run](https://github.com/404SecNotFound/Keymaker-v2/actions/runs/49795771528)
  predates this change. Real signature verification and release review
  remain open.
* Playwright WebKit offline emulation blocked file navigation and local file
  reads. WebKit used blocked HTTP(S) routes from before navigation instead.
  Chromium and Firefox also used offline emulation. These are desktop tests,
  with no claim about physical disconnection, removable media, Windows,
  low-memory laptops, native mobile browsers or every secondary tool.
* The desktop measurements cover the normal guided file path and a text
  stress test at 256 MiB and ten Argon2id passes. A valid matching file
  does not establish freshness or authorship. No changes are made to
  the production release.
