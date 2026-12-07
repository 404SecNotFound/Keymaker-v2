# Post-quantum release signing, owner's runbook

This is the repository owner's runbook for the SLH-DSA release signature. It
implements stage S2 of section 11.7 of
[PQ-RELEASE-SIGNATURE.md](PQ-RELEASE-SIGNATURE.md). That note is the design and
section 11 of it is normative. Where this runbook and section 11 differ,
section 11 wins and this file is wrong.

Read a part through once before doing it. Do not improvise a step. If a step
cannot be done as written, stop (see part 4).

---

## 1. Purpose, and what this is not

This runbook has two jobs.

1. Part 2 is a one-time key ceremony that creates two signing keys, a current
   key and its successor, and the anchor for their fingerprints outside GitHub.
2. Part 3 is what the owner does for every release. The owner rebuilds the
   tag independently, signs a short release statement on an offline machine,
   and publishes the release only after that signature verifies.

What this is not.

- **No key exists until the owner performs part 2.** Nothing in this repository
  has generated one.
- **Nothing in the repository signs anything.** The tools named here build a
  statement and verify a signature. The signing itself is a command the owner
  types, on an offline machine, with a key the owner holds.
- **No automated agent performs this runbook.** Not the ceremony, not a
  signing, not an upload.
- It does not change how the existing Sigstore signature works. The rule is
  both signatures, not either. How a reader checks the Sigstore half is in
  [VERIFYING.md](VERIFYING.md), and this runbook does not repeat those commands.
- It covers the release tarball run locally and nothing else. It says nothing
  about the deployed site, which is not byte-identical to a release.

### Notation

- Commands are in `text` blocks. Type them yourself. Replace every `<...>` and
  every `vX.Y.Z`.
- `<repo>` is the absolute path of the repository checkout on the machine in use
  (on the offline machine, the checkout of 2.1, and later the one carried in
  3.6). `<media>` is the mount point of the clean medium in use. Tools are run
  by absolute path, for example `node <repo>/scripts/pq-statement.mjs ...`, so
  that the working directory can hold the data files.
- **[Unverified]** marks a command or fact that the repository does not confirm.
  Each one says how to confirm it. Do that before the ceremony, not during.
- "Online machine" means a machine you control that has a network and a checkout
  of this repository. "Offline machine" means the air-gapped machine in part 2.

### What the repository does confirm about OpenSSL

Section 10.3 of the design note records what was tested, on OpenSSL 3.5.0,
3.5.10 and 4.1.1.

- The algorithm name is `SLH-DSA-SHA2-256s`.
- Pure mode and an empty context string are the defaults.
- The verify form in section 5.1 works as written.
- Signing is randomised by default. Signature bytes differ on every run.
- The message must be a file. OpenSSL refuses one piped on stdin.
- A `SubjectPublicKeyInfo` for this algorithm is 82 bytes.

Key generation, public key extraction and signing flags are not recorded there.
They appear below marked [Unverified].

---

## 2. One-time key ceremony

Do this once, in one sitting. Allow a full day. Do not start until you can
finish.

### 2.1 Prerequisites

1. **An offline machine.** A computer that is not connected to any network and
   will not be during the ceremony. Remove or disable its network hardware.
   Boot it from media you trust. [Unverified] the repository does not say which
   operating system to use. Choose one you can fully control.
2. **OpenSSL 3.5 or later on that machine.** Section 10.3 records that Ubuntu
   24.04 ships 3.0.13 and Ubuntu 26.04 LTS ships 3.5.5. Debian, Fedora and
   Alpine were not checked. Confirm the version there.

   ```text
   openssl version
   ```

   The output must name a version of 3.5.0 or later. If it names 3.0 or any
   earlier version, stop. That machine cannot do this ceremony.
3. **OpenSSL accepts the algorithm.** Confirm it knows the name.

   ```text
   openssl list -public-key-algorithms
   ```

   [Unverified] this listing command is not recorded in the design note. It is
   standard OpenSSL 3 usage. Look for `SLH-DSA-SHA2-256s` in the output. If it
   is absent, stop.
4. **Four storage media, kept in four places.** Four separate USB drives or
   equivalent, labelled. Two will hold the current key's container and two will
   hold the successor's. No medium holds both, and no place holds a medium of
   each kind. If you only have three places, the two successor media may share
   one, but never with a current medium.
5. **A checkout of this repository at a recorded commit, carried to the offline
   machine on read-only media.** It must include the tool files named in this
   runbook and `reference/keym2.py`. Write the full 40 digit commit hash on
   paper now. It is the commit you will always use to open the key containers.
6. **Python 3 with `cryptography` and `argon2-cffi` on the offline machine.**
   `reference/keym2.py` needs both. [RECOVERY.md](RECOVERY.md) describes
   installing them and installing from downloaded wheels with no network. Do
   that on the online machine and carry the wheels over.
7. **Node and the repository's dependencies on the offline machine**, because
   the second verifier runs under Node. [Unverified] the repository does not
   document carrying `node_modules` to an air-gapped machine. Confirm by running
   the trial in 2.2 on the offline machine and seeing it work with the network
   off.
8. **A domain you control, registered outside your GitHub login**, where you can
   publish a DNS TXT record and a web page. The design note (section 10.5) says
   the key must not be generated until this domain is named. Name it now, and
   write it on the paper copy.
9. **Paper, a pen, and the recovery kit** (see [RECOVERY.md](RECOVERY.md)), for
   the paper copy of the anchor.

### 2.2 Trial run with a throwaway key

The key generation, public key extraction and signing flags in this runbook are
[Unverified]. Confirm them before the real ceremony.

1. On the offline machine, in an empty scratch directory, generate a throwaway
   key with the generation command from 2.4.
2. Extract its public key, compute its fingerprint, and sign a throwaway file
   with the commands in 2.5, 2.6 and 3.7.
3. Verify the throwaway signature with the OpenSSL verify form from 3.8 and with
   the project verifier. Both must accept. Alter one byte of the file and confirm
   both reject.
4. If any command is refused or its flags differ, find the correct form from
   `openssl genpkey -help`, `openssl pkey -help` and `openssl pkeyutl -help` on
   that machine. Write the confirmed forms on paper. Do not use a form you have
   not seen work.
5. Destroy the throwaway key. Delete the scratch directory. Do not reuse the
   throwaway key for anything.

The confirmed forms are what you use below. If they differ from this text, the
paper copy of your confirmed forms wins.

### 2.3 Working directory

1. Create a directory in RAM-backed storage on the offline machine for the
   ceremony, so private keys are not written to disk, and enter it.

   ```text
   mkdir -m 700 /dev/shm/pq-ceremony
   cd /dev/shm/pq-ceremony
   ```

   [Unverified] whether `/dev/shm` is RAM-only on your system, and whether swap
   is off. Confirm with `swapon --show`, which should print nothing. If swap is
   on, turn it off first or choose another approach.
2. Everything private in this part lives only here and on the storage media. Nothing
   private is ever copied to a networked machine.

### 2.4 Generate the current key and the successor key

Generate both in this one sitting. The successor is the only key the project
will accept after the current key is retired or lost.

1. Generate the current key.

   ```text
   openssl genpkey -algorithm SLH-DSA-SHA2-256s -out current.key.pem
   ```

   [Unverified] confirm on the offline machine before the ceremony. See 2.2.
2. Generate the successor key.

   ```text
   openssl genpkey -algorithm SLH-DSA-SHA2-256s -out successor.key.pem
   ```

   [Unverified] confirm on the offline machine before the ceremony. See 2.2.
3. Restrict the files.

   ```text
   chmod 600 current.key.pem successor.key.pem
   ```

### 2.5 Extract each public key

1. Extract the current public key.

   ```text
   openssl pkey -in current.key.pem -pubout -out current.pub.pem
   ```

   [Unverified] confirm on the offline machine before the ceremony. See 2.2.
2. Extract the successor public key.

   ```text
   openssl pkey -in successor.key.pem -pubout -out successor.pub.pem
   ```

   [Unverified] confirm on the offline machine before the ceremony. See 2.2.
3. Check each public key file looks right. It must begin with the line
   `-----BEGIN PUBLIC KEY-----` and end with `-----END PUBLIC KEY-----`. Its DER
   form must be 82 bytes (section 10.3).

   ```text
   grep -v '^-----' current.pub.pem | base64 -d | wc -c
   grep -v '^-----' successor.pub.pem | base64 -d | wc -c
   ```

   Each must print `82`. Any other number means it is not an SLH-DSA-SHA2-256s
   key. Stop. [Unverified] this shell pipeline is standard but is not recorded in
   section 10.3 (only the 82 byte size is). Confirm it in the 2.2 trial.

### 2.6 Compute each fingerprint, and cross-check it

The fingerprint is the SHA-256 of the DER `SubjectPublicKeyInfo`, written as 64
lowercase hex digits (section 11.3). The PEM body is that DER in base64, so it
can be computed with no OpenSSL at all.

1. First tool, standard text utilities only.

   ```text
   grep -v '^-----' current.pub.pem | base64 -d | sha256sum
   grep -v '^-----' successor.pub.pem | base64 -d | sha256sum
   ```

   Each prints 64 hex digits, then `-`. The 64 digits are the fingerprint.
2. Second tool, OpenSSL.

   ```text
   openssl pkey -pubin -in current.pub.pem -outform DER | openssl dgst -sha256
   openssl pkey -pubin -in successor.pub.pem -outform DER | openssl dgst -sha256
   ```

   [Unverified] confirm on the offline machine before the ceremony. Section 10.3
   records that the fingerprint computed by OpenSSL's side and the project's side
   is identical, but not this exact command line.
3. The project verifier computes it as well and prints it on a successful
   verification. You will see it during part 3.
4. The two tools must give the same 64 digits for each key. If they differ, stop
   and find out why before going any further. Do not choose one of them.
5. Write both fingerprints on paper, twice. Read each back digit by digit
   against the screen. Label them CURRENT and SUCCESSOR.

### 2.7 Store each private key as a Keymaker container

Each private key is stored as a Keymaker container and opened only with
`reference/keym2.py` at the commit you wrote down in 2.1. It is never opened
with a build of the artifact the key vouches for.

1. Use a different password for each container. Choose passwords you can
   reproduce from your recovery arrangements. The tool prompts for the password
   and asks you to confirm it. Do not use `--password` on the command line.

   ```text
   python3 <repo>/reference/keym2.py encrypt --in current.key.pem --out current.key.keym
   python3 <repo>/reference/keym2.py encrypt --in successor.key.pem --out successor.key.keym
   ```

   [RECOVERY.md](RECOVERY.md) documents `keym2.py` for decryption and
   inspection. The `encrypt` form above uses the `--in` and `--out` flags that
   `reference/keym2.py` defines for both subcommands. Confirm it works during the
   trial in 2.2.
2. Prove each container opens, to a file in the RAM directory, and that the
   bytes are identical to the original.

   ```text
   python3 <repo>/reference/keym2.py decrypt --in current.key.keym --out current.check.pem
   cmp current.key.pem current.check.pem
   python3 <repo>/reference/keym2.py decrypt --in successor.key.keym --out successor.check.pem
   cmp successor.key.pem successor.check.pem
   rm current.check.pem successor.check.pem
   ```

   `cmp` must print nothing. Any output means stop and do not delete the
   original key.
3. Write the commit hash and the date on the label of each medium.

### 2.8 Place the containers, keeping the successor apart

1. Copy `current.key.keym` to the two media labelled CURRENT. Copy
   `successor.key.keym` to the two media labelled SUCCESSOR. No medium gets
   both files.
2. Keep the successor apart from the current key (section 11.3). A person who
   takes one medium, or everything in one place, must not get both containers.
   Do not store the successor's password beside the current key's password.
3. Store the media in the places you chose in 2.1. Keep a note, on paper, of
   where each is. Do not write the passwords on the media.
4. Check each medium by reading its container back from it and opening it as
   in 2.7 step 2.

### 2.9 Optional paper backup of a key seed

The design note (section 10.1, item 10) says to consider a paper backup.

1. This is optional. It trades a second route to the private key against a
   second thing to guard.
2. [Unverified] the repository does not say how to extract a seed from an
   SLH-DSA key with OpenSSL. If you want a paper backup, work out the method
   during the trial in 2.2 and confirm the seed regenerates the same public key
   and fingerprint. If you cannot confirm that, do not make a paper backup of an
   unconfirmed value.
3. If you make one, treat it exactly like the private key, in its own sealed
   envelope, apart from the other paper.

### 2.10 Create the anchor outside GitHub, before anything is committed

The anchor MUST exist before the key is introduced (section 11.3). Do not commit
a public key or a fingerprint anywhere until this is done.

1. Publish a DNS TXT record on the domain from 2.1 that holds both fingerprints,
   labelled. Use a record name you will remember and write it on the paper copy.
   Put the fingerprints in plain, lowercase hex. [Unverified] the exact record
   name and wording are the owner's to choose. The design note does not fix them.
2. Publish a page on the same domain that states the same two fingerprints, with
   the words CURRENT and SUCCESSOR, the algorithm name `SLH-DSA-SHA2-256s`, and
   the date.
3. Make a paper copy that states the same two fingerprints, the record name, the
   page address and the date. Keep it with the recovery kit.
4. From a different network and a different machine, look up the TXT record and
   load the page. Confirm both show exactly the fingerprints you wrote down in
   2.6. Do this before anything else.
5. The anchor is only as good as the account that controls the domain. Protect
   that account separately from your GitHub login.

### 2.11 What gets committed afterwards

Only after 2.10 is complete and checked, and on the online machine.

1. Public keys and fingerprints only. Never a private key, a container, a
   password, or a seed.
2. Copy `current.pub.pem` and `successor.pub.pem` off the offline machine on
   clean media. They are public. Do not copy anything else.
3. The design note (section 4.1) proposes `keys/release-slhdsa-sha2-256s.pub.pem`
   for the current key. Section 10.2 warns that `.gitignore` contains `*.pem`, so
   a key committed under `keys/` needs its own negation rule or it is silently
   left out. Check with `git status` that the file really is staged.
4. The fingerprints go in `docs/VERIFYING.md` and each release's notes. Those
   changes belong to stage S4 of section 11.7. That stage must not merge before
   this ceremony is finished.
5. Before you trust the committed copy, re-compute the fingerprint of the
   committed public key file as in 2.6 and compare it with the anchor.
6. Wipe the working directory on the offline machine.

   ```text
   cd /
   rm -r /dev/shm/pq-ceremony
   ```

   Then power the machine off. A plain delete is not a secure erase.
   [Unverified] that RAM-backed storage is cleared at power off on your machine,
   and that `/dev/shm` is RAM-only with swap off (see 2.3). Power the machine off
   and do not rely on the delete.

---

## 3. Per-release signing

Do this for every release. The signing machine is the offline machine from part
2. Existing releases are not back-signed. A release without a valid signature is
not a release, so it stays a draft until step 3.11.

Throughout, `vX.Y.Z` is the tag and `<40 hex>` is a full lowercase 40 digit
commit hash.

Run every tool by the absolute path `<repo>/...` and keep the data files in the
working directory (see Notation in part 1 for `<repo>` and `<media>`).

### 3.1 The draft appears

1. Push the annotated tag as described in the header of
   `.github/workflows/release.yml`. The workflow creates the release as a draft
   with three assets, `keymaker-vX.Y.Z.tar.gz`, `SHA256SUMS` and
   `SHA256SUMS.sigstore`. A draft is not a release.
2. This is the target behaviour in section 11.5 step 1. Today `release.yml` does
   not create a draft (it contains no draft step). S4 changes it. Until S4 has
   merged, do not run this part.
3. Open the draft in the GitHub web interface while logged in as the owner. Do
   not publish it. Download the three assets into a new, empty directory on the
   online machine. Call it `draft/`. [Unverified] that a draft's assets can be
   downloaded this way. Confirm it on a throwaway pre-release.

### 3.2 Rebuild the tag independently

The rebuild is on a machine you control, not on GitHub's runners. The
recipe for a tagged release is in section 2 of [VERIFYING.md](VERIFYING.md),
under the paragraph that begins "A tagged release is rebuilt the same way". Follow
that recipe exactly. In outline it is the following.

1. Clone the repository fresh, in a new directory.
2. Check out the tag, with the tag name given exactly.
3. Run `npm ci`.
4. Run the build with the two variables `release.yml` sets and nothing else,
   `KEYMAKER_RELEASE_TAG` set to the tag and `KEYMAKER_BASE_PATH` set to
   `/Keymaker-v2`.

Do not use a cached `node_modules`, a previously built `out/`, or a checkout you
have edited. VERIFYING.md notes that only x86-64 Linux is covered by the
project's own reproducibility checks. If you build elsewhere and the result
differs, that is a stop (see part 4), not a reason to switch machines until one
matches. Use the machine you used in the previous release.

### 3.3 Require a byte-identical SHA256SUMS

1. Compare the rebuilt manifest with the draft's.

   ```text
   cmp out/SHA256SUMS draft/SHA256SUMS && echo IDENTICAL
   ```

2. It must print `IDENTICAL` and nothing else. Anything else, including a
   difference in a single byte, is a stop. Part 4 applies.
3. Record both SHA-256 values for later.

   ```text
   sha256sum out/SHA256SUMS draft/SHA256SUMS
   ```

   Both lines must show the same 64 digits.
4. The draft's tarball must be consistent with that manifest. Unpack the draft's
   tarball into a new empty directory, and check the files against the manifest
   and check the Sigstore signature as [VERIFYING.md](VERIFYING.md) describes for
   a tagged release. Do not retype those commands from memory. Take them from that
   document. Do not leave the signature file or the statement inside the unpacked
   directory (section 11.2).
5. Section 11.5 requires the manifest to be byte-identical. It does not require
   the tarball to be, and section 11.4 says so. `release.yml` builds the tarball
   with
   `tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='UTC 1970-01-01'
   --mode=go-w --format=gnu` piped to `gzip -n -9`, after copying `out/` to
   `keymaker-<tag>` and deleting the empty directories from the copy
   (`find keymaker-<tag> -type d -empty -delete`; `next build` leaves one under
   `_next/`, and the verifier refuses a tarball that holds an empty directory,
   so a hand repack needs the same deletion). Those flags fix the order,
   the owner, the timestamps, the header format and the group and other write
   bits, which `--mode=go-w` clears whatever the runner's umask is. They do not
   fix the execute bits or the group and other read bits, which follow the
   files, so a stricter umask such as 027 or 077 can still clear read bits and
   so change the tarball's bytes, though the verifier accepts the result, and the tar and gzip versions are not pinned. If you repack and the tarball differs while the manifest is identical
   and every file in it verifies, that is not a rebuild failure. Treat a tarball
   whose unpacked files do not all verify against the identical manifest as a
   stop.

   The statement's `tarball-sha256` is the hash of the draft's tarball, which
   you checked file by file against the identical manifest and did not
   reproduce byte for byte. That is what a pass asserts under section 11.4. Say
   in your notes (3.11 step 4) that the tarball was checked file by file.

### 3.4 Confirm the commit the tag points at

1. In the fresh clone, fetch tags and resolve the tag to its commit.

   ```text
   git fetch --tags
   git rev-parse 'vX.Y.Z^{commit}'
   ```

2. Write down the 40 digit result. This is `<40 hex>`. For an annotated tag it
   is the commit the tag object peels to (section 11.1), not the hash of the tag
   object. `git rev-parse vX.Y.Z` without `^{commit}` gives the tag object's
   hash. Never use that value.
3. Confirm it a second way, by a route that does not use that clone. Open the tag
   on GitHub and read the commit it names. The two must agree exactly.
   [Unverified] what the GitHub tag page shows for an annotated tag. Confirm it
   on a throwaway tag first.
4. Confirm the commit is on `main`, as the workflow's own check requires.
5. If the tag is not annotated, or it points anywhere unexpected, stop.
   [Unverified] `git cat-file -t vX.Y.Z` should print `tag` for an annotated tag.
   Confirm that on your git before relying on it.

### 3.5 Build the statement

On the online machine, in the directory that holds the draft's `SHA256SUMS` and
`keymaker-vX.Y.Z.tar.gz`. The release statement is exactly six lines, as section
11.1 defines. Do not edit it by hand.

1. Build it.

   ```text
   node <repo>/scripts/pq-statement.mjs build --repository 404SecNotFound/Keymaker-v2 --tag vX.Y.Z --commit <40 hex> --manifest SHA256SUMS --tarball keymaker-vX.Y.Z.tar.gz > RELEASE-STATEMENT
   ```

   If the command exits non-zero, delete `RELEASE-STATEMENT` and stop. The writer
   refuses invalid values and does not repair them (section 11.1). Do not trim,
   lowercase or retype a value to make it pass. Find out why it was wrong. A
   zero-byte `RELEASE-STATEMENT` is malformed.

2. Check it with the second implementation, which is Python.

   ```text
   python3 <repo>/reference/pq_statement.py check RELEASE-STATEMENT --tag vX.Y.Z --repository 404SecNotFound/Keymaker-v2 --manifest SHA256SUMS --tarball keymaker-vX.Y.Z.tar.gz
   ```

   It must succeed. If it does not, stop. The repository comparison is byte for
   byte and case-sensitive (section 11.1).
3. Read the statement with your own eyes. It must be six lines. The first is
   `keymaker release statement v1`. The tag and commit must be the ones you
   confirmed in 3.4.
4. Hash the statement, and hash the manifest and tarball separately, and write
   all three down.

   ```text
   sha256sum RELEASE-STATEMENT SHA256SUMS keymaker-vX.Y.Z.tar.gz
   ```

### 3.6 Carry it to the offline machine, and compare the hashes there

1. Copy `RELEASE-STATEMENT`, `SHA256SUMS` and `keymaker-vX.Y.Z.tar.gz` to clean
   media and carry them to the offline machine. These are not secret. Do not
   carry anything back on the same media that held key material. Also carry, on
   the same clean media, the current public key file from the committed
   checkout, and `<repo>` at the recorded commit if it is not already on the
   offline machine. Public material only. The 2.1 checkout predates the
   committed key, and the public key files from 2.5 were wiped in 2.11.
2. On the offline machine, hash all three again.

   ```text
   sha256sum RELEASE-STATEMENT SHA256SUMS keymaker-vX.Y.Z.tar.gz
   ```

3. Each hash must equal the corresponding one you wrote down in 3.5. Then check
   that the statement's `sha256sums-sha256` line equals the hash of `SHA256SUMS`
   there, and its `tarball-sha256` line equals the hash of the tarball there.
   Compare by eye, digit by digit, not by trusting the machine that built it.
4. If any pair differs, stop. Part 4 applies.

### 3.7 Sign with randomised signing

1. Create the RAM directory as in 2.3 and open the current key container into
   it, using `reference/keym2.py` at the commit you recorded, never a build of
   the release you are signing.

   ```text
   mkdir -m 700 /dev/shm/pq-sign
   cd /dev/shm/pq-sign
   cp <media>/RELEASE-STATEMENT <media>/SHA256SUMS <media>/keymaker-vX.Y.Z.tar.gz <media>/current.pub.pem .
   python3 <repo>/reference/keym2.py decrypt --in <media>/current.key.keym --out current.key.pem
   chmod 600 current.key.pem
   ```

   Here `<media>` is the carried clean medium for the first line. For the
   decrypt line it is the medium holding `current.key.keym`. Insert that medium
   only now, and remove it after the decrypt. The tool prompts for the password.
   [Unverified] that the container's medium can be mounted and read on the
   offline machine. Confirm it in the 2.2 trial.
2. Sign. Do not pass any option that makes signing deterministic. Section 11.2
   requires randomised signing, and section 10.3 says it is the default.

   ```text
   openssl pkeyutl -sign -rawin -inkey current.key.pem -in RELEASE-STATEMENT -out RELEASE-STATEMENT.slhdsa
   ```

   [Unverified] confirm on the offline machine before the ceremony. The verify
   form in section 5.1 is recorded as working. The sign form is its natural
   counterpart and is not recorded. Confirm it in the trial in 2.2.
3. Check the signature is the right size. It is the raw 29,792 bytes with no
   wrapper (section 11.2).

   ```text
   wc -c RELEASE-STATEMENT.slhdsa
   ```

   It must print `29792`. Any other number is a stop.
4. Sign a second time into a different file and compare the two.

   ```text
   openssl pkeyutl -sign -rawin -inkey current.key.pem -in RELEASE-STATEMENT -out second.slhdsa
   cmp RELEASE-STATEMENT.slhdsa second.slhdsa
   ```

   [Unverified] this is a sanity check of randomisation, derived from the
   section 10.3 statement that signature bytes differ on every run. `cmp` should
   report a difference. If the two files are identical, signing was not
   randomised. Stop and do not use either signature. Delete `second.slhdsa`.
5. Remove the plaintext key as soon as you have signed.

   ```text
   rm current.key.pem
   ```

### 3.8 Verify with both implementations before the signature leaves

The signature does not leave the offline machine until both of these pass.

1. First implementation, OpenSSL. Use the public key file you carried from the
   committed checkout. The next step checks it against the CURRENT fingerprint
   from your paper copy.

   ```text
   openssl pkeyutl -verify -rawin -pubin -inkey current.pub.pem -in RELEASE-STATEMENT -sigfile RELEASE-STATEMENT.slhdsa
   ```

   This is the form recorded as working in section 5.1 and 10.3.
2. Second implementation, the project verifier. The Sigstore step needs a
   network (see VERIFYING.md, "The signature check needs a network") and this
   machine has none, so this run skips that one step with `--no-sigstore`.

   ```text
   node <repo>/scripts/verify-pq-signature.mjs --statement RELEASE-STATEMENT --signature RELEASE-STATEMENT.slhdsa --key current.pub.pem --fingerprint <64 hex> --tag vX.Y.Z --manifest SHA256SUMS --tarball keymaker-vX.Y.Z.tar.gz --repository 404SecNotFound/Keymaker-v2 --no-sigstore
   ```

   `<64 hex>` is the CURRENT fingerprint from your paper copy, typed from the
   paper and not copied from any file. It must exit 0. Besides the hash of the
   tarball, the verifier reads the tarball (section 11.4, step 8). It requires
   the `SHA256SUMS` packed in it to be byte-identical to the one you give it,
   and its regular files to be the files that manifest lists with their listed
   hashes. The only other regular files it allows are that `SHA256SUMS`, a
   `SHA256SUMS.sigstore` of at most 64 KiB whose content it does not verify,
   and an empty `.nojekyll`. It also refuses directories above no listed file,
   names that would collide or mean something else on another system, and
   modes that carry a set-ID, sticky, group-write or other-write bit. A
   tarball it cannot read that strictly is a failure, so a repacked or
   hand-edited tarball is a stop even when its hash is the one in the
   statement.
3. The output of that run says the result is weaker than the documented check.
   That is expected here and only here. This step proves the signature, the
   key, the tag and the two hashes before the signature leaves. The full check,
   with the Sigstore step on, is step 3.10 on the online machine. A release is
   never published on the strength of a `--no-sigstore` run.
4. Neither implementation may report an error or a warning. If they disagree, one
   accepts and the other rejects, that is a defect to investigate and not a
   result. Stop. Part 4 applies.
5. Write down the signature's hash.

   ```text
   sha256sum RELEASE-STATEMENT.slhdsa
   ```

6. Copy `RELEASE-STATEMENT.slhdsa` (the signature) to clean media. Nothing else
   from the offline machine. In particular no key, container or password.
7. Wipe the RAM directory and power the machine off.

   ```text
   cd /
   rm -r /dev/shm/pq-sign
   ```

   A plain delete is not a secure erase. Power the machine off and do not rely
   on the delete (see 2.11 step 6).

### 3.9 Upload the two assets to the draft

1. Take the media to the online machine.
2. Check that the signature file you are about to upload has the same hash as the
   one you verified on the offline machine, which you wrote down in 3.8, and that
   the statement has the hash you wrote down in 3.5.

   ```text
   sha256sum RELEASE-STATEMENT RELEASE-STATEMENT.slhdsa
   ```

3. In the GitHub web interface, edit the draft and attach `RELEASE-STATEMENT` and
   `RELEASE-STATEMENT.slhdsa`. Do not attach anything else. Do not put either
   file inside the tarball, and do not put one in the directory you unpacked the
   tarball into. `scripts/verify-manifest.mjs` reports any unlisted file in that
   directory as unsigned.
4. Save the draft. Do not publish yet.

### 3.10 Run the verifier against the draft's assets

1. Make a new empty directory and download the draft's assets into it again,
   fresh. Do not reuse the files you uploaded. You are checking what GitHub now
   holds.
2. Run the verifier with the Sigstore step on, using the CURRENT fingerprint
   typed from the paper copy.

   ```text
   node <repo>/scripts/verify-pq-signature.mjs --statement RELEASE-STATEMENT --signature RELEASE-STATEMENT.slhdsa --key <pubkey.pem> --fingerprint <64 hex> --tag vX.Y.Z --manifest SHA256SUMS --tarball keymaker-vX.Y.Z.tar.gz --repository 404SecNotFound/Keymaker-v2 --sigstore-bundle SHA256SUMS.sigstore
   ```

   `<pubkey.pem>` is the public key file from your committed checkout. It must
   exit 0. With the Sigstore step on, a pass also means the regular files in
   the tarball are the files of the `SHA256SUMS` that Sigstore vouches for,
   plus the packed `SHA256SUMS`, and at most a `SHA256SUMS.sigstore` and an
   empty `.nojekyll` (section 11.4, step 8). It does not mean the packed
   `SHA256SUMS.sigstore` was checked. Exit status 1 is a failed check. Exit status 2 is an input the verifier
   cannot judge. Either is a stop.
3. Confirm the key file's own fingerprint against the anchor from 2.10, by the
   method in 2.6, if you have not done so for this checkout.
4. Repeat the OpenSSL verify from 3.8 step 1 on these freshly downloaded files.
   [Unverified] that the online machine has OpenSSL 3.5 or later. Check it with
   `openssl version`.

### 3.11 Publish

1. Only when 3.3 to 3.10 all passed, publish the draft in the GitHub web
   interface.
2. Do not edit the assets after publishing.
3. Check the release page shows five assets, the original three and the two new
   ones. Check that the release notes print both the CURRENT and the SUCCESSOR
   fingerprint and that each equals the anchor (section 11.3). [Unverified] that
   `scripts/release-notes.mjs` does this after S4. S4 has not merged.
4. Record in your own notes the tag, the commit, the three hashes from 3.5, the
   date, and which key signed.

The check a reader performs is in [VERIFYING.md](VERIFYING.md). Do not paste its
commands into this runbook.

---

## 4. When something does not match

The rule for this whole part is the same everywhere. **Stop. Do not sign. Do not
publish.** Never retry until it passes. A check that fails and then passes with
the same inputs is a finding to understand, not a result to accept. Each of
these checks exists because the thing it guards is what an attacker would have
changed.

### 4.1 The rebuild differs from the draft

1. Do not sign. The release stays a draft.
2. Find out which side is wrong before you do anything else.
3. Check, in this order.
   1. Did you build with exactly `KEYMAKER_RELEASE_TAG` set to the tag and
      `KEYMAKER_BASE_PATH` set to `/Keymaker-v2`, and nothing else? A missing
      variable changes six files, as [VERIFYING.md](VERIFYING.md) records.
   2. Is the checkout exactly the tag, a fresh clone, and `npm ci` run from the
      lockfile?
   3. Is it the same operating system and CPU architecture the project's own
      checks cover (x86-64 Linux)? VERIFYING.md says other platforms are not
      tested.
   4. Does the draft's `SHA256SUMS` match the one on the Sigstore bundle? Check
      that with the steps in VERIFYING.md.
4. If you cannot explain the difference, treat the draft as untrusted. The CI
   run, the repository or the tag may have been altered. Do not sign over it.
   Delete or abandon the draft only after you have kept its assets for study.
   Report it.

### 4.2 A hash differs on the offline machine

1. Do not sign. Do not use that media again.
2. The copy between machines changed a byte, or the media is faulty, or something
   altered a file. Recompute on the online machine and the offline machine and
   compare by eye.
3. Replace the media. Rebuild the statement from 3.5 and start 3.6 again from a
   clean copy. This is a fresh run from the start with new media, not a retry of
   the failing comparison against the same files.

### 4.3 Verification fails

1. Do not upload the signature. If it is already uploaded, leave the release a
   draft.
2. Read the exit status. 1 means a check failed. 2 means the input was
   unreadable or in the wrong form. Read the message. It names the step.
3. Check, in this order.
   1. Is the fingerprint you typed the CURRENT one from the paper copy?
   2. Is the key file the one you committed, and does its fingerprint equal the
      anchor?
   3. Is the tag you passed the tag you are signing? A signature over a different
      tag fails the tag comparison on purpose.
   4. Are the manifest and tarball the draft's, byte for byte?
   5. Is the signature 29,792 bytes?
4. If OpenSSL accepts and the second implementation rejects, or the reverse, stop.
   Disagreement between the two is a defect in one of them. Do not publish while
   it is unresolved, and do not pick the one you like.
5. Do not sign again over the same statement to see whether a new signature
   passes. Signatures are randomised, so a new one proves nothing about why the
   last one failed.

### 4.4 Something about the machine or the key looks wrong

If you suspect the offline machine, the media or a password was exposed, you are
in part 5. Do not sign anything first.

---

## 5. Loss or compromise of the current key

There is no automatic revocation. This is the limit of any offline key, and the
documentation says so plainly.

### 5.1 The current key is lost, or may be compromised

1. Stop signing with it. Do not sign anything else with the current key, not
   even to announce the change.
2. Decide which it is.
   - **Lost.** The containers are unreadable or gone and nobody else could have
     them.
   - **Compromised.** Someone else may hold it, or the machine, the media or a
     password was exposed.
3. Move to the **published successor only**. Its fingerprint was published with
   the current one at introduction (section 11.3), in the anchor, and on paper.
   A move to any key other than that published successor MUST NOT be trusted on
   the strength of a change visible only on GitHub.
4. Open the successor container with `reference/keym2.py` at the recorded commit,
   on the offline machine, exactly as in 3.7 step 1. Confirm its fingerprint
   matches the SUCCESSOR line on your paper copy before you use it.

### 5.2 Announce the change through the anchor outside GitHub

1. Update the DNS TXT record and the page on your own domain first. State plainly
   that the current key is retired, whether lost or compromised, the date, and
   that the successor is now the key. Keep the old fingerprint on the page,
   marked revoked, so a reader who holds it sees it was retired.
2. Update the paper copy kept with the recovery kit.
3. Only then change the repository. Mark the old fingerprint revoked in
   `docs/VERIFYING.md`, and state the change in `SECURITY.md`, as section 4.3
   describes. Describe the change in the release notes.
4. Check from a different machine and network that the anchor shows the new
   state, before announcing anywhere else.

### 5.3 A key change visible only on GitHub must not be trusted

If the only evidence of a new key is a commit, an edited document, a release note
or a page on GitHub, it must not be trusted. Anyone who controls the repository
can make such a change. This applies to you as well when you are the reader. If
you ever see a key in the repository that does not match the anchor, treat the
repository as compromised, and do not sign.

### 5.4 After moving to the successor

1. The successor is now the current key. There is no further successor until you
   do part 2 again for a new pair.
2. Run a new ceremony soon. Generate a new current key and a new successor, and
   publish both fingerprints through the anchor first, as in 2.10.
3. Releases signed by the retired key remain signed by it. Whether to re-sign
   them is not decided here. Section 11.5 says existing releases are not
   back-signed.

---

## 6. Checklists to print

Each box is one action. Do not tick a box you did not do.

### 6.1 Key ceremony (part 2)

```text
[ ] Domain named and controlled, registered outside my GitHub login
[ ] Offline machine, no network hardware active
[ ] openssl version shows 3.5.0 or later
[ ] openssl lists SLH-DSA-SHA2-256s
[ ] Four media, labelled CURRENT or SUCCESSOR, places chosen
[ ] Repository commit recorded on paper (40 hex): ______________________
[ ] Python libraries installed from wheels, no network
[ ] Trial run with a throwaway key passed, then the key destroyed
[ ] Confirmed command forms written on paper where they differ from the runbook
[ ] Working directory in RAM, swap off
[ ] Current key generated
[ ] Successor key generated
[ ] Both public keys extracted, each DER is 82 bytes
[ ] Fingerprint of each computed with the base64 and sha256sum method
[ ] Fingerprint of each computed with OpenSSL, same digits
[ ] Both fingerprints on paper, twice, labelled CURRENT and SUCCESSOR
[ ] Each private key stored as a container with keym2.py, different passwords
[ ] Each container decrypted and compared with cmp, no output
[ ] Current container on two media, successor on two others, kept apart
[ ] Where each medium is kept noted on paper
[ ] Optional paper backup of a key seed made and confirmed, or deliberately skipped
[ ] DNS TXT record published with both fingerprints
[ ] Page on my domain published with both fingerprints
[ ] Paper copy with the recovery kit
[ ] Anchor checked from another network and machine, digits match
[ ] Only now committed, public keys and fingerprints only
[ ] Committed public key file really staged (.gitignore ignores .pem)
[ ] Committed key fingerprint compared with the anchor
[ ] Working directory removed, offline machine powered off
```

### 6.2 Each release (part 3)

```text
Tag: vX.Y.Z      Commit (40 hex): ______________________________________

[ ] Draft exists with three assets, not published
[ ] Draft assets downloaded to an empty directory
[ ] Fresh clone, tag checked out, npm ci, build with the two variables only
[ ] cmp of rebuilt SHA256SUMS and draft SHA256SUMS prints IDENTICAL
[ ] Draft tarball unpacked, files verified, Sigstore checked per VERIFYING.md
[ ] git rev-parse of 'vX.Y.Z^{commit}' (peeled commit, not the tag object) gives the commit above
[ ] Same commit read on the GitHub tag page, commit is on main
[ ] pq-statement.mjs build run, RELEASE-STATEMENT written
[ ] pq_statement.py check passes, run with --tag, --repository, --manifest and --tarball
[ ] Statement read by eye, six lines, tag and commit correct
[ ] Three hashes written down (statement, manifest, tarball)
[ ] Files carried to the offline machine on clean media
[ ] Three hashes on the offline machine equal the written ones
[ ] Statement lines sha256sums-sha256 and tarball-sha256 equal them
[ ] Key container opened with keym2.py at the recorded commit, in RAM
[ ] Signed with randomised signing, no deterministic option
[ ] Signature is exactly 29792 bytes
[ ] Two signatures differ from each other, second one deleted
[ ] Plaintext key removed
[ ] OpenSSL verify accepts
[ ] verify-pq-signature.mjs --no-sigstore accepts, fingerprint typed from paper
[ ] Only the signature file leaves on clean media
[ ] RAM directory removed, offline machine off
[ ] Statement and signature hashes on the online machine equal the written ones
[ ] RELEASE-STATEMENT and RELEASE-STATEMENT.slhdsa uploaded to the draft only
[ ] Draft assets downloaded fresh, verifier run with Sigstore step on, exit 0
[ ] Committed key's own fingerprint equals the anchor (3.10 step 3)
[ ] OpenSSL verify repeated on the freshly downloaded files (3.10 step 4)
[ ] Published
[ ] Five assets on the release page, notes show both fingerprints
[ ] Notes recorded

ANY box cannot be ticked  ->  stop, do not sign, do not publish, part 4.
```
