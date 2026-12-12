# Post-quantum release signature (design note)

Status. Approved, and partly built. Section 11 is the approved design and is normative. Sections 3 to 9 are the first draft, kept for the record, and section 10 says why they were overridden. Stages S1 (the statement tools, the section 11.4 verifier, vectors and controls) and S2 (the owner's runbook, [PQ-SIGNING-RUNBOOK.md](PQ-SIGNING-RUNBOOK.md)) are done. S3, the key ceremony, has not happened, so no key exists and nothing signs a release with SLH-DSA. S4 and S5 wait on it. Nothing in this note changes the container format, so `FORMAT-V2-DESIGN.md` and the fixture corpus are untouched.

This note covers two items.

1. **Option 1.** Add a SLH-DSA (FIPS 205) signature over each release's
   `SHA256SUMS`, next to the existing Sigstore bundle.
2. **Option 2.** Name the NIST PQC standards in the README's quantum section,
   so a reader arriving from NIST guidance finds the mapping in one place.

Statements marked **[Unverified]** have not been checked in this repository
yet. Each one has a step in the execution plan that turns it into a tested fact
or removes it.

---

## 1. Problem

The container path has no public-key cryptography, and
`tests/browser/no-asymmetric-crypto.spec.ts` checks that. The README's
quantum section already argues that only Grover applies to it, and that
AES-256 and ChaCha20-Poly1305 survive it.

One part of the project is quantum-exposed. Releases are authenticated by a
Sigstore bundle over `SHA256SUMS`, and Sigstore signs with ECDSA. A large enough
quantum computer could forge a signature over a **future** manifest. It cannot
change what an already-verified signature covered, so there is no
harvest-now-decrypt-later risk in the confidentiality sense. This is
hardening, not an emergency.

That paragraph is incomplete, and the audit in
`docs/reports/PQC-AUDIT-2026-12-03.md` (finding P0-1) corrects it. A forged
bundle could also cover altered bytes presented as an **old** release. Anyone
verifying for the first time after such a machine exists would accept it. The
exposure is "trust now, forge later", and it falls on late verifiers such as
an heir. A SHA-256 of a verified `SHA256SUMS`, recorded today and kept with
the recovery kit, is immune to this and needs no key.

## 2. Goal and non-goals

**Goal.** A user who distrusts ECDSA can check a release using a signature
whose security rests only on SHA-256, with a verifier that is not this
project's code.

**Non-goals.**

- Replacing Sigstore. The Sigstore bundle and the GitHub build attestation stay
  exactly as they are. The PQ signature is a third, independent statement.
- Signing the deployed site. Only tagged releases get the PQ signature (see 6.4).
- Any change to the container format, the app, or `connect-src 'none'`.
- ML-KEM, HQC or any recipient mode. ROADMAP.md already defers those.

## 3. Algorithm choice

**SLH-DSA-SHA2-256s**, pure mode (no pre-hash), empty context string.

| Property | Reason |
|---|---|
| Hash-based (FIPS 205) | Security reduces to SHA-256 and SHA-512, because the category 5 SHA2 parameter sets use both. No lattice assumption. This matches the README's "symmetric only" position. |
| SHA2 rather than SHAKE | SHA-256 is already the project's hash, and SHA-512 is its sibling in the same family. No new hash family to trust. |
| 256 (category 5) | Matches the AES-256 posture the README defends against Grover. |
| `s` (small) rather than `f` (fast) | Signing is slow (seconds) but happens once per release, offline. Verification stays fast. A smaller signature is the better trade. |

Sizes, from the FIPS 205 parameter table, confirmed against real output in section 10.3.

| Parameter set | Public key | Signature |
|---|---|---|
| SLH-DSA-SHA2-256s | 64 bytes | 29,792 bytes |
| SLH-DSA-SHA2-128s (not used) | 32 bytes | 7,856 bytes |

The 128s row is kept for comparison only. There is no fallback set. A 30 KB
file next to a multi-megabyte tarball does not matter.

**Why not ML-DSA (FIPS 204).** It is smaller and faster, and it is the CNSA 2.0
choice. It also adds a lattice assumption the project does not otherwise need.
A once-per-release signature does not need ML-DSA's speed. If a future
requirement names CNSA 2.0 explicitly, ML-DSA-87 can be added beside SLH-DSA
without changing anything in this design.

## 4. Key custody

This is the main cost and the main decision.

Sigstore is keyless. The trust anchor is the workflow identity
`release.yml@refs/tags/vX.Y.Z`. SLH-DSA has no keyless equivalent, so a
long-lived private key has to exist somewhere.

| Option | Verdict |
|---|---|
| A. Key held offline by the owner. Signed by hand after CI publishes. | **Chosen.** The key never touches CI, a runner or a GitHub secret. |
| B. Key stored as a GitHub Actions secret. | Rejected. Anyone who can change a workflow on `main` could sign or read the key. That is weaker than the keyless identity it sits beside. |
| C. Hardware token. | Not available. No common HSM or token supports SLH-DSA today **[Unverified]**. Revisit later. |

### 4.1 Generation and storage

- Generated once, on an offline machine, with the verifier in 5.1.
- The private key is stored as a **Keymaker container** (Argon2id, AES+ChaCha
  chained) on two offline media in two locations. The project's own threat
  model already covers that storage, so it adds nothing new to trust.
- The public key is committed as `keys/release-slhdsa-sha2-256s.pub.pem`.

### 4.2 Distribution of the public key

A key committed to the repository proves nothing on its own, because anyone who
controls the repository can replace it. The anchor is the key's
**fingerprint**, defined as the SHA-256 of the DER `SubjectPublicKeyInfo`. It
is published in several places that would all need to be changed at once.

1. `docs/VERIFYING.md` and the README.
2. Every release's notes, through `scripts/release-notes.mjs`.
3. The commit that introduces the key. Git history makes a later swap visible.
4. One place outside GitHub that the owner controls (to be chosen in step P0.3).

### 4.3 Rotation and compromise

- **Rotation** means a new key whose introducing commit is signed by the old
  key, with a statement covering both fingerprints.
- **Compromise** means a statement in `SECURITY.md`, the old fingerprint marked
  revoked in `docs/VERIFYING.md`, and the next release signed by a new key.
  There is no automatic revocation. This is the same limit any offline key has,
  and the document must say so plainly.

## 5. Verification

### 5.1 Primary verifier (not this project's code)

OpenSSL 3.5 or later. Section 10.3 confirms the algorithm name `SLH-DSA-SHA2-256s` and that this command works as drafted. Section 11.4 replaces what it verifies.

```text
openssl pkeyutl -verify -rawin \
  -pubin -inkey release-slhdsa-sha2-256s.pub.pem \
  -in SHA256SUMS \
  -sigfile SHA256SUMS.slhdsa
```

Until P1.1 passes, this block is `text`, not `bash`, so no gate runs it and no
generator copies it.

Known gap. Ubuntu 24.04 ships OpenSSL 3.0 (this container reports 3.0.13).
Many users will not have 3.5. The document must say which distributions do,
and give a container one-liner for everyone else.

### 5.2 Second verifier (cross-check)

`@noble/post-quantum` 0.7.1, from the same author as the `@noble/ciphers` the project already depends on, pinned exactly as a devDependency. Section 10.3 confirms its SLH-DSA-SHA2-256s support. It runs in `scripts/verify-pq-signature.mjs`.

Two independent implementations must agree on accept **and** reject. This is
the same reasoning as the Python and TypeScript parity gate. Two
implementations that disagree about rejection is a real defect, even when both
accept the good case.

### 5.3 What the signature asserts

"The holder of this key approved these exact bytes of `SHA256SUMS`." It does
**not** assert who built the site or from which commit. Sigstore and the build
attestation still answer that. `docs/VERIFYING.md` must say this as clearly as
its existing section on what the Sigstore signature asserts.

## 6. Release flow

### 6.1 Order of events

1. CI cuts the release exactly as today (`release.yml`, unchanged in behaviour).
2. The owner downloads `SHA256SUMS` from the published release and checks its
   Sigstore bundle with the documented `cosign` command. **The owner signs only
   what verified.**
3. The owner signs offline, producing `SHA256SUMS.slhdsa`.
4. The owner uploads it with `gh release upload vX.Y.Z SHA256SUMS.slhdsa`.
   This is additive. The existing publish step's "identical bytes or refuse"
   rule is not touched, because the asset name is new.
5. `verify-pq.yml` (new) runs on `release: edited`, on a schedule and on
   demand. It downloads the assets and runs both verifiers against the pinned
   fingerprint. It holds `contents: read` only.

### 6.2 Gap window

Between steps 1 and 4, a release has no PQ signature. The release notes say so
in one line, and `verify-pq.yml` reports "unsigned" as a distinct state from
"bad signature". An unsigned release older than 7 days fails the scheduled run,
so it gets noticed.

### 6.3 Back-signing

Existing releases are **not** back-signed by default. Signing an old manifest
today asserts something about bytes the owner approved long ago, which is only
honest if the owner re-verifies each one first. Decision deferred to P0.4.

### 6.4 Why not the deployed site

The site redeploys on every merge to `main`. Signing by hand after each deploy
is not sustainable, and a key in CI was rejected in section 4. Users who want PQ
assurance verify a tagged release and compare it to the site, which
`docs/VERIFYING.md` already teaches.

## 7. Gates and negative controls

Every check below must be shown to fail when the thing it tests is removed.

| Gate | Negative control that must fail it |
|---|---|
| Both verifiers accept a known-good test vector | Flip one byte of `SHA256SUMS` |
| Both verifiers reject a wrong key | Sign with a second throwaway key |
| Both verifiers reject a truncated signature | Drop the last byte |
| Both verifiers reject a different parameter set | A 128s signature presented as 256s |
| Fingerprint printed in README, VERIFYING.md and notes is identical | Edit one copy |
| `release-notes-test.mjs` binds the notes' OpenSSL block to VERIFYING.md | Change one flag on one side |
| The documented OpenSSL block executes and accepts | Run it against a tampered manifest and require a non-zero exit |
| `verify-pq.yml` distinguishes unsigned from bad | Upload a corrupt signature to a test release |

Test vectors use a throwaway key committed under `scripts/fixtures/pq/`, never
the release key. They are append-only, like the KEYM fixtures, with their own
`SHA256SUMS` line.

## 8. Option 2. README wording

Proposed addition to the README's quantum section, placed after "What would
change this".

> **How this maps to the NIST post-quantum standards.** ML-KEM (FIPS 203) and
> HQC are key-encapsulation mechanisms. There is no key exchange in a
> container, so neither applies, and the recipient-mode condition above is
> where ML-KEM would enter. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are
> signature schemes. There are no signatures in a container either. The one
> signature this project produces is over each release's `SHA256SUMS`, and
> that is where SLH-DSA is used (see [docs/VERIFYING.md](docs/VERIFYING.md)).
> FN-DSA is not used.

The final paragraph of the section ("noted here rather than acted on") changes
in the same pull request that ships option 1, not before. Until then, option 2
ships alone with the SLH-DSA sentence reading "is the planned use".

The wording above was not what shipped. The audit found that the project
produces more than one signature and that "planned" overstated the position.
The README now names the deployment signature, the release signature and the build attestation, and says the SLH-DSA design is approved, that its verifier exists, and that nothing signs a release with it yet. The README is the text of record.

---

## 9. Execution plan

Each phase is one pull request, stacked on the one below, as the house rules
require for items that touch the same files.

### P0. Decisions (owner, no code)

| # | Decision | Default if not decided |
|---|---|---|
| P0.1 | Approve SLH-DSA-SHA2-256s | Approved as written |
| P0.2 | Approve offline custody (4, option A) | Approved as written |
| P0.3 | Name the out-of-GitHub fingerprint location | Blocks P4 |
| P0.4 | Back-sign existing releases or not | Not back-signed |

### P1. Prove the verifiers (removes every [Unverified])

1. Run OpenSSL 3.5+ in a container and confirm the algorithm name, the
   key-generation command and the exact sign and verify flags. Record the
   container image digest used.
2. Pin `@noble/post-quantum` and confirm SLH-DSA-SHA2-256s support.
3. Generate a throwaway key. Sign with OpenSSL and verify with noble, then the
   reverse. Both directions must pass.
4. Confirm the sizes in section 3 against real output.
5. Update this note. Anything that fails changes the design here first.

Exit criterion. Both directions pass, and all four rejection controls in
section 7 fail correctly in both verifiers.

### P2. Option 2 (README only)

1. Add the section 8 paragraph using the "planned use" wording.
2. Run `npm run test:recovery` and `npm run test:release-notes` to confirm
   nothing that parses the README broke.

Can merge before P1 finishes. It makes no claim P1 could falsify except the
SLH-DSA sentence, and that sentence says "planned".

### P3. Tooling and tests

1. `scripts/verify-pq-signature.mjs` (noble), taking a manifest, a signature
   and a public key, and returning a non-zero exit on any failure.
2. Throwaway-key fixtures under `scripts/fixtures/pq/` with `SHA256SUMS` lines.
3. `scripts/verify-pq-signature-test.mjs` covering every row of section 7.
4. A CI job that runs the documented OpenSSL command inside the pinned
   container against the fixtures, so the command in the documentation is
   executed, not just copied.
5. Show every negative control failing, and record the output in the PR body.

### P4. Documentation and release notes

1. New section in `docs/VERIFYING.md` with the OpenSSL block (now `bash`),
   the fingerprint, what the signature asserts, and the OpenSSL 3.5
   availability gap.
2. Extend `scripts/verifying-doc.cjs` and `scripts/release-notes.mjs` to carry
   the block and the fingerprint. Extend `release-notes-test.mjs` to bind them.
3. Check the in-app verify page still builds. `verifying-doc.cjs` requires
   exactly one block per needle, so the new needle must be distinct.
4. Commit the real public key. This is the introducing commit referred to in
   section 4.2.

### P5. Release workflow

1. `.github/workflows/verify-pq.yml` with `contents: read` only, triggered on
   release edits, a schedule and manual dispatch.
2. One line in the release notes about the gap window.
3. No change to `release.yml`'s publish step.

### P6. First signed release

1. Owner generates the real key offline and stores it as a Keymaker container.
2. Cut the next release normally.
3. Verify with cosign, sign, upload.
4. Confirm `verify-pq.yml` goes green against the live release.
5. Update the README's final paragraph and ROADMAP.md.

### Effort and risk

[Inference] P1 to P5 are roughly 3 to 5 working sessions. P6 is under an hour
of owner time per release after the first.

| Risk | Mitigation |
|---|---|
| OpenSSL CLI does not support SLH-DSA as assumed | P1 finds out before any doc changes. Fallback is a different independent verifier, chosen in this note first. |
| Owner loses the key | Two offline copies. A lost key means rotation, not a broken release, because Sigstore still verifies. |
| Users never check it | Accepted. It is an additional assurance, not the primary path. |
| The gap window is forgotten | Scheduled run fails after 7 days unsigned. |

---

## 10. Review findings (overrides sections 3 to 6 and 9)

An independent adversarial review of this note returned "do not ship as
designed". The findings below were checked against the repository where a
file reference is given. Items marked **[Unverified]** were not.

### 10.1 Defects in the design as written

| # | Severity | Defect | Required change |
|---|---|---|---|
| 1 | Critical | Section 6.1 has the owner sign whatever passed the Sigstore check. The signature then only repeats what CI said. A compromised repository or account gets a valid PQ signature for free. | The owner rebuilds the tag on a machine they control, requires a byte-identical `SHA256SUMS`, confirms the tag's commit, and compares the hash on the offline machine before signing. Section 5.3 then reads "the key holder independently rebuilt this tag, got a byte-identical `SHA256SUMS`, and checked the tarball against it file by file" (section 11.4 states this in full). |
| 2 | Critical | Section 6.2 makes "unsigned" a normal published state. Every attacker in scope can strip or withhold the signature. The 7-day rule only alerts the owner, through GitHub. | `release.yml` creates a **draft**. The owner rebuilds, signs, uploads, then publishes. A release without a valid signature is not a release. The verifier exits non-zero on a missing signature. |
| 3 | High | Three of the four fingerprint locations in 4.2 sit inside GitHub. Release notes are generated from `docs/VERIFYING.md`, so they are a copy and not a second source. The command in 5.1 has no fingerprint step, so it accepts an attacker's key with an attacker's signature. | Add a mandatory fingerprint comparison to the documented procedure. The verifier takes the expected fingerprint as an argument. The out-of-GitHub anchor (P0.3) must exist before the key is introduced. |
| 4 | High | Rotation signed by the old key alone is what a key thief would publish. Revocation by editing files in the repository can be done by anyone who controls the repository. Git cannot sign a commit with SLH-DSA **[Unverified]**. | Generate a successor key in the same ceremony and publish both fingerprints at introduction. Compromise moves only to that successor. A key change visible only on GitHub must not be trusted. |
| 5 | High | A user who checks only the PQ signature is weaker than today against a classical attacker. One stolen long-lived key replaces "compromise CI and leave a transparency log entry". | The rule is both signatures, not either. The verifier checks the Sigstore bundle and the SLH-DSA signature together by default. |
| 6 | High | Section 6.4 says a release can be compared to the deployed site. `docs/VERIFYING.md` says a release is not byte-identical to a deployment. | State that PQ assurance covers the release tarball run locally and nothing else. Remove the comparison claim. |
| 7 | Medium | Section 3 says SLH-DSA-SHA2-256s rests only on SHA-256. That is false. The category 5 SHA2 parameter sets also use SHA-512 (FIPS 205 section 11.2, confirmed in the `@noble/post-quantum` 0.7.1 source). | Choose SLH-DSA-SHA2-128s, which uses SHA-256 only and matches the README's "about 128-bit after Grover" argument, or keep 256s and correct the text. Drop the "fallback" parameter set. |
| 8 | Medium | The signature covers raw manifest bytes with no tag or purpose. An old, validly signed release can be presented as current. | Sign a short canonical statement naming the repository, tag, commit, and the SHA-256 of both `SHA256SUMS` and the tarball, with a fixed first line as a domain label. |
| 9 | Medium | Fault attacks on hash-based signing are known. | Use randomised (hedged) signing. Verify every signature with the second implementation on the offline machine before it leaves. |
| 10 | Medium | Section 4.1 says storing the key in a Keymaker container "adds nothing new to trust". Opening it means running the artifact the key vouches for. | Decrypt only with `reference/keym2.py` at a recorded commit. Consider a paper backup of the key seed. |
| 11 | Medium | Section 7 lacks the control that matters most, which is an attacker's key and signature run through the documented procedure. The "128s as 256s" control is rejected by length alone. | Add that control, plus a same-length wrong-parameter-set signature, appended bytes, a replayed older statement and a missing signature file. Never upload a corrupt signature to the production repository. |
| 12 | Low | Section 9 publishes the fingerprint in P4 but generates the key in P6. | The key ceremony moves ahead of the documentation phase. |

### 10.2 Facts established by the repository map

- `.gitignore` contains `*.pem`. The test vectors are let through by a
  negation rule. A committed release public key under `keys/` would need its
  own rule, or it is silently left out and a test passes locally and fails in
  CI.
- `scripts/verifying-doc.cjs` requires exactly one bash block per needle, and
  `next.config.js` calls it at load. A new block that repeats the phrase
  `cosign verify-blob` or `sha256sum -c SHA256SUMS`, even in a comment, breaks
  every build.
- `tests/browser/verify-page.spec.ts` forbids self-certifying wording on the
  verify page. OpenSSL's own success message matches the forbidden pattern, so
  expected output must not be printed there.
- No test forbids an extra release asset, and the publish step never touches
  an unlisted one. All five existing releases report `immutable: false`.
- `scripts/verify-manifest.mjs` reports any unlisted file in the checked
  directory as unsigned, so a signature file saved inside the unpacked release
  directory fails that check.

### 10.3 What has now been tested

These replace the matching **[Unverified]** marks earlier in this note.

- **OpenSSL.** Built from signature-checked source and run on 3.5.0, 3.5.10
  and 4.1.1. The verify command in section 5.1 works as drafted. The algorithm
  name is `SLH-DSA-SHA2-256s`. Pure mode and an empty context are the defaults.
- **Sizes.** The table in section 3 is correct. The `SubjectPublicKeyInfo` is
  82 bytes for 256s and 50 bytes for 128s, with OIDs 2.16.840.1.101.3.4.3.24
  and 2.16.840.1.101.3.4.3.20 (RFC 9909).
- **Second verifier.** `@noble/post-quantum` 0.7.1, pinned exactly as a
  devDependency, driven by `scripts/verify-pq-signature.mjs`. Its test,
  `npm run test:pq-signature`, runs in CI against throwaway vectors in
  `scripts/fixtures/pq/`.
- **Cross-check, both directions.** OpenSSL 3.5.10 accepts the vectors noble
  signed and rejects a signature under the wrong key. The noble verifier
  accepts what OpenSSL signed and rejects a flipped manifest byte, a wrong
  key, and a truncated or extended signature. The key fingerprint computed by
  each side is identical.
- **Signing is randomised by default.** Signature bytes differ on every run.
  A gate that compares emitted bytes must sign with OpenSSL's
  `-pkeyopt deterministic:1`, or compare accept and reject only.
- **The manifest must be a file.** OpenSSL refuses a manifest piped on stdin.
- **Availability.** Ubuntu 26.04 LTS ships OpenSSL 3.5.5 and Ubuntu 24.04
  ships 3.0.13. Debian, Fedora and Alpine were not checked.
- **Signing time.** About 0.6 seconds for 256s on the test machine, not
  "seconds".

Not tested. Hardware token support, and running OpenSSL from a container
image.

### 10.4 What this means for the decision

The signature is only worth shipping if the owner will do all of the following
for every release.

1. Rebuild the tag independently and sign only when `SHA256SUMS` is
   byte-identical and every file in the tarball verifies against it.
2. Keep a fingerprint anchor outside GitHub.
3. Treat an unsigned release as unpublished.

If any of the three is not acceptable, the honest outcome is option 2 alone.
The README paragraph already ships, and the release signature stays recorded
as the quantum-exposed part with no action taken.

### 10.5 Decisions taken by the owner

Recorded on 2026-12-03.

| Decision | Answer |
|---|---|
| The three commitments in 10.4 | Accepted, all three, for every release. This also accepts the required changes in 10.1. |
| Parameter set (10.1 item 7) | SLH-DSA-SHA2-256s is kept. It is the set the verifier and its tests already implement. Section 3 now says it rests on SHA-256 and SHA-512. The fallback set is dropped. |
| Out-of-GitHub fingerprint anchor | A DNS TXT record and a page on a domain the owner controls, registered outside the owner's GitHub login, with a paper copy kept with the recovery kit. The domain is not yet named, and the key must not be generated until it is. |
| Tag signing, tag ruleset rules, immutable releases | All three, in that order. Signed tags first, then `required_signatures` and a creation rule on the tag ruleset, then immutable releases after a trial on a throwaway pre-release. These are the owner's repository settings. They are classical hardening and do not change the quantum exposure. |

When this was recorded nothing was built. No key exists, and nothing signs a release with SLH-DSA.


---

## 11. Design as approved (normative)

This section is the design. Where it differs from sections 3 to 9 it wins.
Section 10 says why. Words such as MUST are used in their RFC 2119 sense.

Nothing here creates a key. The key ceremony, the anchor outside GitHub and
the repository settings are the owner's, and no automated agent performs them.

### 11.1 What is signed

The owner signs a **release statement**, not the manifest. The statement is a
small text file that names the release and commits to its bytes.

A statement is exactly six lines. Each line ends with one LF (0x0A). There is
no byte order mark, no CR, no blank line and nothing after the last LF. Every
byte is printable ASCII (0x20 to 0x7E) or LF. Each line after the first is a
field name, a colon, one space, and a value. The fields appear in this order
and no other.

```text
keymaker release statement v1
repository: <owner>/<name>
tag: <tag>
commit: <40 lowercase hex digits>
sha256sums-sha256: <64 lowercase hex digits>
tarball-sha256: <64 lowercase hex digits>
```

| Line | Rule |
|---|---|
| 1 | The literal text `keymaker release statement v1`, as the whole line. It is the domain label. A signature over anything whose first line is not exactly this text is not a release signature. |
| `repository` | `<owner>/<name>`, with exactly one `/`. Each part matches `[A-Za-z0-9._-]{1,100}` in full. |
| `tag` | Matches `v[0-9]+\.[0-9]+\.[0-9]+` in full, with no leading zero in any number except a lone `0`. |
| `commit` | The full commit the tag points at. 40 lowercase hex digits. |
| `sha256sums-sha256` | SHA-256 of the bytes of the release's `SHA256SUMS` file, written as 64 lowercase hex digits. |
| `tarball-sha256` | SHA-256 of the bytes of `keymaker-<tag>.tar.gz`, written as 64 lowercase hex digits. The file name is derived from the tag and is not a field. |

A writer MUST emit exactly this form. A reader MUST reject anything else,
including a seventh line, a missing final LF, a duplicated or reordered field,
uppercase hex, a tab, or two spaces after a colon. There is one valid encoding
of a given release, so two implementations that build a statement from the
same inputs MUST produce identical bytes.

The points below settle readings that the text above left open. They are
normative.

- **Separator.** A field name is followed at once by a colon and exactly one
  space (0x20). There is no space before the colon. The value is every byte
  from there to the LF. A value is never empty and never ends in a space.
- **Digits.** A digit is one of the ASCII characters `0` to `9`. A hex digit
  is one of `0` to `9` and `a` to `f`. No other Unicode digit is one.
- **Tag.** The numbers have no length limit. A suffix such as `-rc1` or
  `+build` is not a tag.
- **Repository.** The pattern is the only rule. A part such as `.github` is
  valid. Comparison with an expected repository is byte for byte, so it is
  case-sensitive.
- **Commit.** For an annotated tag this is the commit the tag object peels
  to, not the tag object itself. Only 40-digit object names are valid in
  version 1 of the statement.
- **The writer refuses.** A writer given an invalid value, such as uppercase
  hex or a value with surrounding white space, MUST fail. It MUST NOT repair
  the value. A writer MUST NOT emit bytes its own reader rejects.
- **File names.** A tool that hashes the manifest or the tarball hashes the
  bytes of the path it is given. The name of that path is not checked. What
  binds the tarball to the tag is that the statement carries both.
- **Command lines.** A tool that builds a statement takes each value as a
  separate argument after its flag. It accepts a value that begins with a
  hyphen, because `-owner/name` is a valid repository. It refuses a flag
  given twice, an abbreviated flag and the `--flag=value` form, so that two
  tools given the same command line never build from different values.
- **Empty input.** A statement of zero bytes is malformed.
- **Which rule is reported.** When a statement breaks more than one rule, the
  rule a reader names is not specified. Two readers MUST agree on accept or
  reject and on the exit status, not on the wording.

The statement is readable by a person. Someone with only `openssl`,
`sha256sum` and their eyes can check the signature over the file and then
compare each line with what they have. The verifier in 11.4 automates that. It
is not required.

### 11.2 The signature

- Algorithm. SLH-DSA-SHA2-256s (FIPS 205), pure mode, empty context string.
- Message. The statement file's bytes, exactly as in 11.1.
- Signing MUST be randomised (hedged). Deterministic signing is for test
  vectors only.
- The signature is the raw 29,792 bytes with no wrapper.

Release assets, beside the existing three:

| Asset | Content |
|---|---|
| `RELEASE-STATEMENT` | The statement. |
| `RELEASE-STATEMENT.slhdsa` | The raw signature over it. |

Neither file goes inside the tarball or the unpacked folder.
`scripts/verify-manifest.mjs` treats any unlisted file there as unsigned.

### 11.3 Keys and the fingerprint

- A public key is a PEM `PUBLIC KEY` block holding an RFC 9909
  `SubjectPublicKeyInfo` for SLH-DSA-SHA2-256s, parsed as strictly as
  `scripts/verify-pq-signature.mjs` already does.
- The **fingerprint** is the SHA-256 of the DER `SubjectPublicKeyInfo`, written
  as 64 lowercase hex digits.
- Two keys are generated in one ceremony, the **current** key and its
  **successor**. Both fingerprints are published together at introduction.
  The successor's private key is stored apart from the current one and is not
  used until the current key is retired or lost.
- A move to any key other than the published successor MUST NOT be trusted on
  the strength of a change visible only on GitHub.
- The fingerprints are published in `docs/VERIFYING.md`, in each release's
  notes, and at one anchor outside GitHub that the owner controls. The anchor
  MUST exist before the key is introduced. Its location is the owner's to
  name.

### 11.4 Verification

A verifier is given the statement, the signature, the public key, the
**expected fingerprint**, the tag the user believes they are checking, the
`SHA256SUMS` file and the tarball. It MUST perform every step below and MUST
exit non-zero unless all of them pass.

1. Parse the public key strictly. Compute its fingerprint.
2. Compare the fingerprint with the expected one. They MUST be equal. The
   expected fingerprint is a required input. A verifier MUST NOT take it from
   the key file, the release, or any default.
3. Verify the signature over the statement bytes under that key.
4. Parse the statement strictly, as in 11.1. This happens after step 3 so
   that no field of an unsigned statement is ever reported as fact.
5. The statement's `tag` MUST equal the expected tag. This is what stops an
   old, validly signed release from being presented as the current one.
6. The statement's `repository` MUST equal the expected repository.
7. SHA-256 of the given `SHA256SUMS` MUST equal `sha256sums-sha256`.
8. The given tarball MUST match the statement and MUST be the tarball of the
   given `SHA256SUMS`. Both parts are required.
   - The SHA-256 of the given tarball MUST equal `tarball-sha256`.
   - The verifier MUST then read the tarball itself and apply the rules in
     "The tarball is read" below. The `SHA256SUMS` packed inside it MUST be
     byte-identical to the given one, and its regular files MUST be the files
     that manifest lists, each with its listed hash. Besides those, only the
     members that section names may be packed, and the directories, names and
     metadata MUST be as it says, so that unpacking the tarball produces what
     the manifest describes and nothing else.

   The second part is what ties the tarball to the Sigstore half. Step 9
   vouches for the given `SHA256SUMS` and for nothing else, and the SLH-DSA
   statement alone can name any tarball. Without this part, a holder of only
   the SLH-DSA key could sign a statement for a genuine `SHA256SUMS` and a
   swapped tarball, serve the genuine manifest and bundle beside it, and pass
   every step while the user runs the swapped files. One stolen long-lived key
   would then be enough (10.1 item 5).
9. The Sigstore bundle for `SHA256SUMS` MUST also verify, with the identity
   `release.yml` at the expected tag. The rule is both signatures, not either.
   A verifier MAY offer an explicit switch that skips this step for use with
   no network. When it is used, the output MUST say that the result is weaker
   than the documented check against an attacker who holds only the SLH-DSA
   key.

A missing signature file is a failure, not a distinct "unsigned" state.

Exit status. 0 when every step passes. 1 when a check fails. 2 for usage
errors and input the verifier cannot judge, such as an unreadable file or a
key that is not the expected form.

The points below settle readings that the steps left open. They are
normative.

- **The expected fingerprint** is 64 lowercase hex digits. Any other form is
  a usage error. It is never normalised.
- **A missing or unreadable signature file** is found at step 3 and exits 1.
  Any other missing or unreadable input exits 2. Both are non-zero, and
  neither is a pass.
- **The bundle is a message signature.** Step 9 accepts only a Sigstore
  bundle that carries a signature over the given bytes. An attestation
  bundle (a DSSE envelope) from the same workflow binds no bytes here and
  MUST be refused. The release workflow publishes such an attestation at
  every tag, so accepting one would reduce the rule of both signatures to
  the SLH-DSA signature alone.
- **A signed statement that fails the 11.1 parse** exits 1. The verifier
  could judge it, and it is not a release statement.
- **The Sigstore identity** is
  `https://github.com/<repository>/.github/workflows/release.yml@refs/tags/<tag>`,
  built from the expected repository and tag, with the GitHub Actions issuer.
  It MUST be compared as an exact string. A pattern match is not enough,
  because the identity for one tag is a prefix of the identity for another.
  No environment variable changes it.
- **The bundle is checked against the same bytes** that step 7 hashed.
- **The tarball is read.** The second part of step 8 is strict, and a tarball
  the verifier cannot classify is a failure (exit 1), not a pass. The rules
  describe the archive `release.yml` packs, a gzip of a GNU tar of
  `keymaker-<tag>/`, and nothing looser. The code does what this list says
  and nothing stricter or looser; where it refuses something, this list says
  so.
  - *Compression.* The file is exactly one gzip member whose header flags are
    zero (as `gzip -n` writes it). The deflate stream ends exactly where the
    eight-byte trailer begins, the trailer's CRC-32 and size match the
    decompressed bytes, and nothing follows it. The decompressed size is at
    most 512 MiB. A decompression error is a failure.
  - *Archive.* The decompressed bytes are 512-byte blocks. Each header has the
    magic `ustar` NUL `00` (POSIX ustar) or `ustar` two spaces NUL (GNU), and a
    correct checksum. Numeric fields are written the way GNU tar writes them,
    and no other form is read: mode, uid and gid are seven octal digits and a
    NUL, size and mtime are eleven octal digits and a NUL, and the checksum is
    six octal digits, a NUL and a space. The base-256 form is refused. The
    name field and the ustar prefix field are text that ends at the first
    NUL, and every byte after it in the field is zero. Reserved bytes are
    zero: in a GNU header every byte from offset 345 (where ustar has the
    prefix, and GNU has its atime, ctime and sparse fields), in a ustar header
    the last twelve bytes. The padding after each member's data is zero. The
    archive ends with two zero blocks followed by zero bytes only.
  - *Member types.* The type flag is a single ASCII character. `0` is a regular
    file (the old NUL type is refused) and `5` is a directory. A directory has
    size zero. Every other type is refused, among them hard and symbolic
    links, device nodes, FIFOs, contiguous and sparse files, pax headers
    (`x`, `g`), the long-link header (`K`) and the volume header. The link-name
    field of a member is empty. `L`, the GNU long-name header, is understood
    because the tar in `release.yml` writes one for a name over 100 bytes. It
    is read in the GNU format only. Its data is 2 to 4096 bytes: one name
    followed by exactly one NUL, which is the last byte. It applies to the one
    member after it. That member's own name field MUST be a prefix of the long
    name; it may be empty, and GNU tar writes the first 99 bytes there. Only
    the long name is used. A second `L` in a row, or an `L` with no member
    after it, is refused. A ustar name is the prefix, a slash and the name,
    when the prefix is not empty. What is checked of an `L` header itself: the
    magic, the checksum, the forms of its numeric fields (its mode field must
    be seven octal digits and a NUL, but the value is not read), uid, gid and
    mtime, the user and group name and device fields, that every byte from 345
    to 511 is zero, the data size and the padding, and that its own name field
    is text with zeros after its NUL. Its own name, the value of its mode and
    its link-name field are not checked, because nothing reads them.
  - *Metadata.* `release.yml` packs with `--owner=0 --group=0 --numeric-owner
    --mtime='UTC 1970-01-01' --mode=go-w --format=gnu`, and the headers GNU tar
    writes for it were read to see what that fixes. uid and gid are 0, mtime is
    0, and the user name, group name and device major and minor fields are all
    zero bytes, in every header including `L`. They are required to be so.
    `--mode=go-w` clears the group and other write bits of every member
    whatever the runner's umask, and `--format=gnu` pins the header format.
    The rest of the mode follows the modes `cp -r out` gave the files and is
    not fixed by the workflow. It is bound only as far as unpacking can be
    harmed: no set-user-ID, set-group-ID or sticky bit, no group or other write
    bit, owner read on every file, and owner read and search on every
    directory. Execute bits and group and other read bits are not bound. Mode
    0 or 0777 is refused, so is 4777. Under umask 022 the two added flags
    change no byte of the tarball. Without them a runner whose umask is 002
    would write 664 and 775 and this rule would refuse the genuine release:
    the verifier fails closed, which is why the flags are in `release.yml`
    and the rule is not loosened. No other field is invented: what the
    workflow does not fix is not bound beyond the safety rules above.
  - *Names.* Every member is under the one top directory `keymaker-<tag>`,
    where `<tag>` is the statement's tag. Below it, a name is `/`-separated,
    not absolute, valid UTF-8 that is already in Unicode normalisation form
    C (a name that is not is refused, and not repaired), and has no empty,
    `.` or `..` part. A directory name may end in one `/`. No part may
    contain a control character (C0 or C1), a format character (Unicode
    category Cf, which includes the zero-width and the bidirectional marks),
    a line or paragraph separator, or any of `\ : < > " | ? *`. No part may
    end in a dot or a space, because Windows drops them. No part may be a
    Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1`
    to `LPT9`, and the same with a superscript digit `¹`, `²` or `³` in
    place of the digit, which Windows also treats as a device), with or without
    an extension, in any case. The last two rules
    cost nothing on a real release, whose names are plain, and they stop a
    name from meaning something else on a system the verifier does not run on.
  - *Collisions.* Two different names collide when they are equal after
    NFKC normalisation and case folding (the characters upper-cased and
    lower-cased, so that `ss` and the German sharp s are one). A collision is
    refused, between any two members or between a member and a directory
    above another, in any depth. This is the stricter of the two usual
    readings, applied to every part of every path, because on a
    case-insensitive or normalising file system a directory `INDEX.HTML`
    would be unpacked onto the file `index.html`. Beyond collisions, no name
    occurs twice, and no name is both a file and the parent of another name.
  - *Directories.* A directory member is allowed only if it is the top
    directory or lies above a regular file of the tarball. An empty directory,
    a directory that matches no listed file's path, and a directory named
    like a file the release never lists (`.git`, `SHA256SUMS.sigstore`,
    `.nojekyll`) are refused. `next build` left one empty directory in `out/` when
    measured, under `_next/` and named for the build id, so the Package step of
    `release.yml` deletes empty directories from its copy of `out/` before it
    runs `tar` (`find "keymaker-$TAG" -type d -empty -delete`), and does not
    rely on `actions/upload-artifact` and `actions/download-artifact` having
    dropped it on the way to that job. The deletion removes no file, so the
    tarball is the one a transfer that drops empty directories gives; a test
    runs the step as written on both trees and requires the same bytes. A
    later step runs this reader on the packed tarball
    (`scripts/check-release-tarball.mjs`), so a tarball the verifier would
    refuse fails the workflow. Neither step has been run by GitHub Actions
    here, and what the two artifact actions do with an empty directory is not
    tested.
  - *Limits.* The reader keeps every name, and a tree node for every path
    part, in memory, so a small hostile archive could otherwise exhaust the
    heap and abort the process instead of failing. A tarball is refused when it
    holds more than 20,000 members, or when the names of its members total more
    than 1 MiB (1,048,576 bytes). A manifest is refused when it has more than
    20,000 lines or its names total more than 1 MiB. The check is made as each
    member is read, before its name is kept, so an archive over a limit is
    refused at the member that crosses it and not after all of them: the
    20,001st member, or the member whose name takes the total past 1 MiB,
    whichever comes first. The names are counted in UTF-8 bytes, in the tarball
    and in the manifest alike. The limits are far above a real release, which
    is dozens of short names. They do not bound the memory an accepted archive
    needs, because the file data is read as well: that is bounded by the 512 MiB
    decompression cap, and an archive that decompresses to nearly that size
    used about 1.1 GB of resident memory when measured.
  - *The manifest* is read as strictly. Every line is 64 lowercase hex
    digits, two spaces, a name, and an LF. The name follows the *Names* and
    *Collisions* rules above, so a manifest whose own names would collide, or
    would unpack onto one another, is reported as such and not read further.
    There is at least one line, no name occurs twice, and no line names
    `SHA256SUMS`, `SHA256SUMS.sigstore`, `SHA256SUMS.sigstore.json` or
    `.nojekyll`, none of which `scripts/build-manifest.mjs` ever lists. The
    tarball may hold `SHA256SUMS`, `SHA256SUMS.sigstore` and an empty
    `.nojekyll`, as *The binding* says (a genuine `out/` holds all three). It may not hold `SHA256SUMS.sigstore.json`, which nothing in the
    release writes: a tarball that packed it would be refused as an unlisted
    file, not allowed to carry it.
  - *The binding.* The member `SHA256SUMS` MUST be present and byte-identical
    to the given `SHA256SUMS`. The other regular files MUST be exactly the
    files the manifest lists, each with its listed SHA-256. Besides those,
    two members MAY appear, because `release.yml` packs `out/` after it signs.
    `SHA256SUMS.sigstore` MUST be at most 64 KiB (a real bundle is a few
    KiB), and byte-identical to the given Sigstore bundle when one was given.
    `.nojekyll` MUST be empty. Any other regular file is refused as unlisted.
  - *What this does not bind.* The content of `SHA256SUMS.sigstore` inside the
    tarball is not verified: with Sigstore on it equals the bundle the user
    gave, which a JSON reader may accept with fields it ignores, and with
    `--no-sigstore` it is any bytes up to the size limit. A user is not asked
    to use that file, and the verifier does not canonicalise the bundle. The
    execute bit and the group and other read bits of every member, the order
    of members, and the bytes of the tarball itself are not bound either.
  - *A pass with `--no-sigstore`* still reads the tarball. The embedded
    `SHA256SUMS.sigstore` is then not compared with anything, and the result
    is the weaker one that step 9 describes.
- **The switch is explicit.** A verifier given neither a bundle nor the skip
  switch MUST stop with a usage error. Given both, likewise.
- **The commit is not checked.** The verifier has no checkout to compare it
  with. It reports the commit only after every step has passed. The commit is
  the signer's statement of what they rebuilt.
- **Output.** No field of the statement appears in any message before step 3
  has passed.

What a pass asserts. The holder of the expected key independently rebuilt
this tag and got a byte-identical `SHA256SUMS`, checked every file in the
draft's tarball against that manifest, and signed a statement naming the
exact bytes of the manifest and of the tarball. The verifier itself has
checked the second of those. The regular files in the tarball are exactly the
files of the given `SHA256SUMS`, each with its listed hash, together with the
packed `SHA256SUMS` (identical to the given one) and at most a
`SHA256SUMS.sigstore` (size-limited, and its content not verified) and an
empty `.nojekyll`. The directories are only the top directory and those above
those files. No two names collide once case and Unicode form are ignored, none
is a Windows device name or ends in a dot or a space, and no member carries a
set-ID or sticky bit, a group or other write bit, an unreadable mode, or an
owner, time, user name, group name or device number other than the ones the
workflow writes. With step 9, that manifest is the one Sigstore vouches for. A
pass does not bind the execute bit, group and other read bits, member order, or
the content of the packed `SHA256SUMS.sigstore`. The tarball itself is not
required to be rebuilt byte for byte, so a pass does not say that an
independent rebuild reproduces the tarball's bytes. The packing in
`release.yml` clears only the group and other write bits of the file modes
and does not pin the tar and gzip versions, so two correct rebuilds can pack
different tarballs from identical files. A changed tarball is still refused, because the statement
pins its hash (step 8). A pass covers the release tarball run locally and
nothing else. It says nothing about the deployed site, which is not
byte-identical to a release.

### 11.5 Release flow

1. `release.yml` creates the release as a **draft** with the existing three
   assets. A draft is not a release.
2. The owner rebuilds the tag on a machine they control and requires a
   `SHA256SUMS` byte-identical to the draft's.
3. The owner confirms the commit the tag points at.
4. The owner builds the statement, carries it to the offline machine,
   compares its two hashes there, and signs.
5. Before the signature leaves the offline machine, the owner verifies it
   with the second implementation. That machine has no network, so this
   check uses the skip switch of step 9 in 11.4 and is the weaker one.
6. The owner uploads `RELEASE-STATEMENT` and `RELEASE-STATEMENT.slhdsa` to
   the draft. On a machine with a network, the owner runs the full 11.4
   verifier against the draft's assets, Sigstore step included, and only
   then publishes.

The private key is decrypted only with `reference/keym2.py` at a recorded
commit, never with a build the key is about to vouch for.

Existing releases are not back-signed.

### 11.6 Gates and negative controls

Each row MUST be shown to fail when the thing it tests is removed.

| Gate | Control that must fail it |
|---|---|
| Two statement implementations emit identical bytes for the same inputs | Change one implementation's field order, spacing or line ending |
| Both statement readers reject every malformed form in 11.1 | Relax one rule in one reader |
| Both signature implementations accept the good vector | Flip one byte of the statement |
| Both reject a wrong key | A second throwaway key's signature |
| Both reject a truncated and an extended signature | Drop or append one byte |
| A same-length signature of another parameter set is rejected | A 256f-sized or random 29,792-byte blob |
| The attacker case fails. A valid signature by the attacker's own key, with that key supplied, is rejected | Remove the fingerprint comparison |
| A replayed statement fails. A valid signature over an older tag's statement is rejected | Remove the tag comparison |
| A swapped manifest or tarball fails. The tarball case is shown with a second genuine tarball of the same manifest (the same files packed with another gzip level, without the record padding or without directory entries), which the reader accepts, so that only the comparison of the tarball's SHA-256 with the statement's can refuse it. A fake tarball does not show it, because the reader refuses that first | Remove either hash comparison |
| A tarball that is not the tarball of the Sigstore-verified manifest fails. A validly SLH-DSA-signed statement over a genuine manifest and a swapped tarball is rejected, and so is a tarball with an unlisted file, a missing file, a changed file, a different embedded `SHA256SUMS` or a repeated name | Remove the tarball contents check of step 8 |
| A tarball that unpacks into more than the manifest lists fails. An unlisted or empty directory, a name that collides with another once case or Unicode form is ignored, a Windows-special name, a mode with a set-ID, sticky, group-write or other-write bit, a mode that leaves a file unreadable, and an owner, time or name field the workflow does not write are each rejected, and a genuine tarball from GNU tar with the flags read out of `release.yml` still passes, under umask 022 and under 002 | Remove the directory, collision, name or metadata rule, remove `--mode=go-w --format=gnu` or the `find` line that deletes empty directories from the Package step of `release.yml`, or remove the step after it that runs the reader |
| A hostile archive is refused early. More than 20,000 members, or names totalling more than 1 MiB, in a tarball or in a manifest, are rejected after the first members past the limit, not after the whole archive is read | Remove the member or name-size limit |
| A missing signature file fails with a non-zero exit | Treat missing as a separate state |
| The Sigstore step is on by default | Make the skip switch the default |

Test vectors use throwaway keys under `scripts/fixtures/pq/`, never a release
key. They are append-only. A corrupt signature is never uploaded to the
production repository.

### 11.7 Order of work

| Stage | Content | Needs |
|---|---|---|
| S1 | This section. Statement builder and reader in two implementations, a byte parity gate, the 11.4 verifier, vectors and every control in 11.6. | Nothing from the owner. |
| S2 | The owner's runbook for the ceremony and for signing a release. | Nothing from the owner. |
| S3 | Key ceremony. Anchor outside GitHub. Public keys and fingerprints committed. | The owner, offline. |
| S4 | `docs/VERIFYING.md`, release notes and their binding tests. `release.yml` creates a draft. | S3, because the documents print the fingerprints and a draft with no key cannot be published. |
| S5 | First signed release. README and ROADMAP updated. | S4. |

S4 MUST NOT merge before S3. Changing `release.yml` to drafts while no key
exists would leave every release unpublishable.
