# Verifying a Keymaker deployment

Keymaker's README says plainly that **whoever serves the bundle is the trust
anchor**. Reading the source on GitHub tells you nothing about the JavaScript
that arrived in your browser this morning. That is true of every web app, and
it matters more here than for most, because this one is asked to hold seed
phrases.

This document is how you stop taking that on trust.

The running app links to a
[**Verify this build**](https://404secnotfound.github.io/Keymaker-v2/verify.html) page
that names the commit it was built from and prints these commands filled in for that
deployment — generated from this file, so the two cannot drift. Start there if you have
the app open; this document is the full reasoning behind it, including what the checks
do not cover.

There are two separate questions, they fail for different reasons, and it is
worth knowing which one you are answering.

| Question | Answered by | What a failure means |
|---|---|---|
| Is the site I fetched the artifact CI produced? | the signed manifest | someone altered the files after the build |
| Does that artifact correspond to the source I can read? | rebuilding it | the published source is not what was deployed |

The first without the second is weak: it proves GitHub built *something*, not
that the something matches the code you reviewed. The second without the first
tells you the source is reproducible but not what is actually being served.

---

## 1. Check the deployed site against its signed manifest

Every deployment publishes two extra files at its root:

- `SHA256SUMS` — a SHA-256 for every file in the build
- `SHA256SUMS.sigstore` — a Sigstore bundle signing that manifest

Start with those two and nothing else, in a folder of their own:

```bash
# Fetch the manifest and its signature, and nothing else yet.
mkdir -p site && cd site
BASE=https://404secnotfound.github.io/Keymaker-v2
curl -fsSL -o SHA256SUMS          "$BASE/SHA256SUMS"
curl -fsSL -o SHA256SUMS.sigstore "$BASE/SHA256SUMS.sigstore"
```

Then check who signed the manifest, before you use anything in it. The next step
turns every line of `SHA256SUMS` into a file name on your disk, and the site you
are checking wrote those lines. With [cosign](https://docs.sigstore.dev/):

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/deploy.yml@refs/heads/main' \
  SHA256SUMS
```

Then fetch exactly the files the manifest names and check them against it. Run
this in the same shell and folder, because it uses `$BASE` from the first step:

```bash
# Read the manifest once and use only that copy. Accept it only on positive
# evidence: no NUL byte, every line a SHA-256, two spaces and a plain relative
# path, and no line naming the manifest or its signature. Nothing is fetched
# unless every check has reported a clean result.
if manifest=$(cat SHA256SUMS) &&
   LC_ALL=C tr -d '\000' < SHA256SUMS | cmp -s - SHA256SUMS &&
   [ "$(printf '%s\n' "$manifest" | LC_ALL=C grep -Evc '^[0-9a-f]{64}  [A-Za-z0-9_]([A-Za-z0-9._-]*[A-Za-z0-9_-])?(/[A-Za-z0-9_]([A-Za-z0-9._-]*[A-Za-z0-9_-])?)*$')" = 0 ] &&
   [ "$(printf '%s\n' "$manifest" | LC_ALL=C grep -Eic '^[0-9a-f]{64}  SHA256SUMS(\.sigstore)?$')" = 0 ]
then
  printf '%s\n' "$manifest" | sed 's/^[0-9a-f]\{64\}  //' |
    while IFS= read -r file; do
      curl -fsSL --create-dirs -o "$file" "$BASE/$file" || echo "not fetched: $file" >&2
    done
else
  echo "refusing: SHA256SUMS is not a list of hashes and plain relative paths" >&2
  false
fi &&
sha256sum -c SHA256SUMS
```

**Why it refuses before it fetches.** The site chooses every line of
`SHA256SUMS`, and each line becomes a path that `curl` writes to. A line such as
`../../.bashrc` or `/home/you/.ssh/authorized_keys` would make the recipe
overwrite a file outside `site/` with whatever the site serves, and
`sha256sum -c` would then print `OK` for it, because the same site chose the
hash. So every line has to be a SHA-256, two spaces and a plain relative path:
letters, digits, `.`, `_` and `-`, in components that start with a letter, a
digit or `_` and do not end in `.`. That one test rules out `..`, a leading `/`,
`-` or `.`, a trailing `.`, a `:`, a backslash, a space, every control
character other than NUL, and any line of another shape. A NUL byte is refused
by a separate byte-level test first, because `grep` and the shell split a line
at a NUL differently and so would not see the same name. A manifest that lists
`SHA256SUMS` or `SHA256SUMS.sigstore` is refused as well, since fetching either
would replace the file you just verified.

The manifest is read once, into a variable, and the checks and the fetch loop
both read that copy. Nothing written into `site/` while the loop runs can change
what the loop reads. The fetch branch is reached only when `cat`, `cmp` and
both `grep` checks have run and reported a clean result, so a `grep` that errors
refuses rather than fetches. If `printf` or `sed` themselves fail, the loop is
given no lines, so nothing is fetched either, and `sha256sum -c` then fails. On
refusal nothing is fetched, a message goes to stderr, and the command returns
non-zero rather than exiting, so pasting it into a terminal does not close the
terminal. The trailing-dot rule is for Windows,
where a name ending in `.` is the same file without it.

The signature check does not make this one redundant. It is only as good as the
identity you give it ([below](#where-you-got-that-identity-is-the-whole-question)),
and a site that signs its own manifest with its own workflow passes it.

**Why this fetches a list instead of crawling.** `wget -r` follows links, and a
deployment contains files nothing links to: the error page, the service worker,
and the router payloads the app requests at runtime. Measured on the current
build, **23 of 58 manifest entries are unreachable by link-following**, a
mirror made that way is missing a third of the artifact, and `sha256sum -c`
reports every one as a failure. That is a recipe which cries wolf on an honest
deployment, and the first thing it teaches is to ignore it.

The manifest is the file list. Reading it is also the stronger check: a crawler
can only find what the site chooses to link, whereas every signed file appears
here whether the site links it or not.

`sha256sum` is on every Unix machine and has nothing to do with this project,
which is the point: that step needs no software you have to trust us about.

Or, from a clone of this repository, run the script over the folder you just
mirrored. It does both halves at once, file hashes *and* signature identity.
**Run it in the clone, and never inside the mirrored folder.** The recipe leaves
your shell inside `site/`, which holds files the site chose, and names such as
`package.json` and `scripts/verify-manifest.mjs` pass the path check. `npm ci`
there would run the site's install scripts, and `node scripts/verify-manifest.mjs`
there would run the site's own copy of the script, which can print whatever it
likes. The `cd` is chained with `&&` so that nothing runs if it fails:

```bash
# In your clone of this repository, not in the mirrored folder.
cd /path/to/your/clone &&
npm ci &&
node scripts/verify-manifest.mjs /path/to/site
```

### The same check, against a tagged release

A release carries those same two files as assets, alongside a tarball of the
build. Its purpose is to give you something to download and check *against* —
without one, both files exist only at the root of the live site, which is the
very thing in question.

One thing changes, and only one: a release is produced by
`.github/workflows/release.yml` running on a tag, not `deploy.yml` running on
`main`, so the certificate identity ends in `release.yml@refs/tags/<tag>`.
Substitute that into the command above and nothing else moves.

Do not skip the substitution and do not guess at it. Neither identity verifies
the other's artifact, and that failure looks exactly like tampering. You do not
have to retype it either — every release's notes print the command already
filled in, and those notes are **generated from this file** by
`scripts/release-notes.mjs`. There is one copy of that command in this
repository, and `scripts/release-notes-test.mjs` fails the build if a second one
appears or if the two drift.

From a clone, the same substitution works for the script. Unpack the archive
into a new, empty folder **outside** the clone, never into it. The archive
chooses its own member names, and one named `scripts/verify-manifest.mjs`
unpacked into the clone replaces the verifier you are about to run with a copy
that prints whatever it likes:

```bash
# In your clone of this repository. The archive goes into a new folder outside it.
cd /path/to/your/clone &&
unpacked=$(mktemp -d) &&
tar -xzf /path/to/keymaker-v2.0.0.tar.gz -C "$unpacked" &&
[ "$(ls -A "$unpacked")" = "keymaker-v2.0.0" ] &&
KEYMAKER_CERT_IDENTITY='https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/release.yml@refs/tags/v2.0.0' \
  node scripts/verify-manifest.mjs "$unpacked/keymaker-v2.0.0"
```

The `ls -A` line refuses an archive holding anything beside the one
`keymaker-v2.0.0/` folder. `scripts/verify-recipe-test.mjs` runs this block
against an archive that carries its own `scripts/verify-manifest.mjs`.

A release is built with the Pages base path, which is why it is not a drop-in
for hosting somewhere else, and it is labelled as the tagged release: the
footer says `v2.0.0` rather than `v2.0.0-dev`. That label is compiled in, so a
release is **not** byte-identical to a deployment of the same commit: the
chunk that carries the label, the HTML and router payloads that reference that
chunk by its content hash, and the service worker's precache list all differ.
Every other file is the same bytes. Rebuilding a release therefore sets one
more variable than rebuilding the deployment; [section 2](#2-rebuild-it-yourself)
gives both commands, and `scripts/release-recipe-test.mjs` fails the build if
the release one stops matching what `release.yml` actually sets.

### A second statement about the same bytes, from GitHub

Releases cut after this section was written also carry a GitHub **build attestation** on the tarball and on `SHA256SUMS`. It is SLSA provenance, signed through the public Sigstore instance (the same one the manifest signature uses, because this repository is public) by the same `release.yml` run that signed the manifest. It sits beside the signature above, not in place of it,
and it needs nothing but GitHub's CLI:

```bash
gh attestation verify keymaker-v2.3.0.tar.gz \
  --repo 404SecNotFound/Keymaker-v2 \
  --signer-workflow 404SecNotFound/Keymaker-v2/.github/workflows/release.yml
```

What it asserts is that this exact file was produced by that workflow in this
repository, which is the same claim the cosign command makes about the
manifest. Two signers, two tools, one set of bytes. Both rest on the same Sigstore roots, so the attestation is a second statement and not an independent one. Pass `--signer-workflow`:
without it the check accepts any workflow in the repository, which is the same
loosening as `cosign verify-blob` without `--certificate-identity`. This is the
convenience path; the manifest signature above is the one every release's
notes print, and the one this document teaches first, because it does not
depend on GitHub's CLI existing in the year you need it.

### Optional release timestamp

After checking the tag's signature, look for `RELEASE-STATEMENT.ots`.
Keep it beside the original archive and `SHA256SUMS`, outside the unpacked
site. [Verify the timestamp](RELEASE-TIMESTAMPS.md) against your expected
tag and commit. A successful check ties those files to a Bitcoin block.
It cannot establish who published them or the exact time of publication.
An absent or pending proof supplies no time evidence. The signature and
file checks above still apply to every release.

### What the signature actually asserts

Keyless signing means there is no long-lived private key to store, rotate, or
leak. The deploy workflow proves its identity with the OIDC token GitHub mints
for it, Fulcio issues a short-lived certificate bound to that identity, and the
signature is logged in Rekor.

So the check is **not** "was this signed by a key we published" — that only
moves the trust problem to however you got the key. It is "was this signed by
*this workflow*, in *this repository*". If someone serves you a modified bundle,
they cannot produce that signature without compromising the repository itself.

The certificate identity is the load-bearing argument, so pass it explicitly.
`cosign verify-blob` without `--certificate-identity` will happily accept a
signature from *anybody*.

### Where you got that identity is the whole question

The paragraph above holds only if the identity you passed is the right one, and
it is worth following what happens when it is not — because that failure is
silent and it looks exactly like success.

Sigstore keyless signing is available to **any** GitHub repository, free and
without approval. Someone who controls the origin serving you Keymaker can
therefore:

1. build a modified bundle;
2. generate `SHA256SUMS` over their own files;
3. sign that manifest with a workflow in *their* repository, obtaining a real
   Fulcio certificate and a real Rekor entry; and
4. serve a verify page that prints their own workflow in
   `--certificate-identity`.

Run the commands exactly as that page presents them and `sha256sum -c` passes,
`cosign verify-blob` prints **Verified OK**, and both results are correct.
Nothing has been forged. The signature is genuine — it is simply not ours.
`--certificate-oidc-issuer` does not discriminate either, because their workflow
authenticates to the same GitHub issuer this one does.

So the identity string is the trust root of everything on this page, and a trust
root obtained from the artifact under examination is not a trust root at all.
**The identity has to reach you by some route other than the deployment you are
checking.** Reading it here, in the repository, is such a route. Reading it off
the running app's verify page is not: that page is served by the origin whose
honesty is the open question.

No better-written page can fix this. A page cannot establish its own provenance,
and one that appeared to would be lying — which is why the in-app page states
what the build *claims* and refuses to certify itself. The only useful response
is to be explicit about which value carries the weight, and this is it.

#### The form of the check that does not have this problem

`node scripts/verify-manifest.mjs`, shown above, is run from a clone with
no `KEYMAKER_CERT_IDENTITY` set. It uses the identity compiled into the script —
the one in the source you cloned, not one handed to you by the site being
tested. That makes it strictly stronger than pasting the `cosign` command out of
a running deployment, and it is the form to prefer when the question is *"is
this deployment genuine?"* rather than *"are these files internally
consistent?"*.

The `cosign` invocation stays, because it depends on nothing of ours and is the
right tool when you would rather not run our script either. Take the identity
from the repository rather than from the page, and it answers the same question.

### The signature check needs a network, and it has a shelf life

`sha256sum -c` works offline. The signature check does not, by default.
`scripts/verify-manifest.mjs` calls `verify()` from the `sigstore` package with
no offline option set, and the script has no flag for one. That client first
refreshes Sigstore's TUF metadata from `tuf-repo-cdn.sigstore.dev`, which is how
it learns the current Fulcio and Rekor keys, so the check contacts that host
every time it runs. (`sigstore` does have `tufForceCache` and `tufRootPath`
options; this script passes neither.)

That client starts from a root embedded in the package. For `sigstore` 5.0.1,
the version pinned in this repository today, the embedded root is TUF root
version 16 and it expires on 2027-04-22 (`node_modules/@sigstore/tuf/seeds.json`).
An expired root is not the end of the road while the network is available: the
client accepts its own expired starting root and fetches newer roots from the
mirror, each signed by the one before. What it cannot do is finish offline. From
reading the client code, not from running it: with no network and an expired
root, `tuf-js` refuses to load timestamp metadata ("Final root.json is
expired"), so the check fails rather than passing on stale data. Whether the
`cosign` command behaves the same has not been checked; it uses its own TUF
client.

So if you are verifying years from now from an old checkout, use a current
checkout, or current `sigstore` or `cosign` tooling, and be online. Do not read
a failure of this kind as tampering without first updating the tooling.

None of this touches the hash anchor. A SHA-256 of a `SHA256SUMS` you have
already verified, recorded alongside the recovery kit (see
[RECOVERY.md](RECOVERY.md)), can be compared with `sha256sum` on any machine,
today or later, with no network and no Sigstore client involved.

---

## 2. Rebuild it yourself

The build is reproducible: rebuild the commit a deployment claims to be, and
you get the same bytes it is serving. CI enforces that on every change, and
[what it enforces exactly](#what-reproducibility-is-actually-checked-against)
is written down below rather than left to be assumed.

```bash
git clone https://github.com/404SecNotFound/Keymaker-v2
cd Keymaker-v2
git checkout <the commit the deployment claims>
npm ci

# The deployed site is served from a subdirectory, which is baked into the
# asset paths — a root build will not match it.
KEYMAKER_BASE_PATH=/Keymaker-v2 npm run build

diff out/SHA256SUMS ../site/SHA256SUMS && echo "identical"
```

If those manifests match, the deployed artifact was built from exactly the
source you just read.

A tagged release is rebuilt the same way with one more variable. `release.yml`
sets `KEYMAKER_RELEASE_TAG` to the tag it is building, which is what labels the
artifact as the release rather than a rolling build of `main`; leave it unset
and six files come out different, for the reason given in
[section 1](#the-same-check-against-a-tagged-release). Substitute the tag:

```bash
git checkout <tag>
npm ci

# The same two variables release.yml builds with, and nothing else.
KEYMAKER_RELEASE_TAG=<tag> KEYMAKER_BASE_PATH=/Keymaker-v2 npm run build

diff out/SHA256SUMS ../keymaker-<tag>/SHA256SUMS && echo "identical"
```

### What makes this possible

Next generates a random build id per build, which appears in
`_next/static/<buildId>/` paths and inside the emitted HTML. That single value
was the only thing making two builds of one commit differ — every JS and CSS
chunk already hashed identically. It is now pinned to the commit SHA
(`next.config.js`), and CI compares whole builds so it cannot quietly regress.

### What reproducibility is actually checked against

Worth being exact, because "reproducible" is a word that invites a reader to
assume more than was measured. Two things run on every change:

| Gate | What it varies | What it therefore proves |
|---|---|---|
| `npm run verify:reproducible` | Nothing but the clock, the locale and `HOME`, on one runner, once as a rolling build and once labelled as the release since the label is compiled in | The build is a function of its source, not of when it ran, on both channels. Catches a `Date.now()` in a bundle on the change that introduces it. |
| `reproducible-elsewhere` (ci.yml) | A different runner per leg, a different checkout path, a different Node major (22 and 24) | A *different machine* building the same commit gets the same bytes — which is the claim this page asks you to act on. |

Both build with `KEYMAKER_BASE_PATH=/Keymaker-v2`, so what is compared is the
artifact that gets published rather than a root build that never ships.

**Not checked: a different operating system, or a different CPU architecture.**
Every runner above is x86-64 Linux, and this page will not tell you something
has been verified when it has not. The caveat is not a formality either: the
build pulls platform-specific native binaries — SWC, Lightning CSS, esbuild,
libvips — so a macOS or arm64 machine compiles the bundle with *different
compiler code*, not merely on a different kernel. Whether it emits identical
bytes is untested here.

If you rebuild on another platform and the manifests match, that is the
strongest result available and worth saying so. If they differ, please report
it rather than assuming it is expected: the difference would tell us which of
those binaries is not deterministic across targets, which is worth knowing.

If you are building from a source tarball with no git metadata, set the id
explicitly:

```bash
KEYMAKER_BUILD_ID=<commit sha> KEYMAKER_BASE_PATH=/Keymaker-v2 npm run build
```

---

## What this does not prove

Being precise here matters more than sounding reassuring.

- **It does not audit the code.** Verification tells you the files you downloaded
  and checked match the source in the repository. Whether that source is correct
  is what review, the test suites and the independent Python implementation in
  `reference/` are for. The review on record,
  [SECURITY-AUDIT.md](../SECURITY-AUDIT.md), covers the v1 core and not the
  current format; [AUDIT-BRIEF.md](AUDIT-BRIEF.md) says what a review of the
  current format would need.
- **It does not protect against a compromised repository.** If someone can push
  to `main` and trigger the deploy workflow, the signature will be valid — it
  is an honest signature over a malicious build. Reproducibility does not help
  either, because the source would match too. What catches that is the commit
  history being public and the diff being reviewable.
- **It does not cover a browser extension**, a compromised device, or a
  compromised TLS path *after* you have verified. Verification is a check on
  the artifact, not on the machine running it.
- **A signature is not a promise about behaviour.** It says who produced these
  bytes. It says nothing about whether those bytes are any good.
- **It does not verify itself, and neither does the in-app page.** Every check
  here is only as good as the certificate identity you passed, and a deployment
  that is lying to you will hand you an identity that makes its own signature
  verify. See [Where you got that identity is the whole
  question](#where-you-got-that-identity-is-the-whole-question) — this is the
  limit worth understanding before any of the others.

## If verification fails

Do not use the deployment, and do not assume it is a bug in these instructions.

- `sha256sum -c` reporting a mismatch means the file differs from what was
  signed.
- `verify-manifest.mjs` reporting an **unsigned** file means something is being
  served from the same origin, under the same CSP, that nobody signed for.
- The mirror step printing `refusing: SHA256SUMS is not a list of hashes and
  plain relative paths` means the manifest holds something no honest build
  produces. CI runs that step against every build, so it is not a quirk
  of the recipe. Do not loosen the check to get past it.
- A signature failure with the correct identity flags means the manifest was not
  signed by this repository's workflow. Check first that the identity matches
  the artifact in front of you — `deploy.yml@refs/heads/main` for the live site,
  `release.yml@refs/tags/<tag>` for a release. Verifying one against the other's
  identity fails, and it fails in a way indistinguishable from a forgery.

Any of these is worth reporting through
[SECURITY.md](../SECURITY.md). Your existing `.keym` files are unaffected either
way — they are decryptable with `reference/keym2.py` (or `reference/keym.py` for
a v1 container) and the printed procedure
in [RECOVERY.md](RECOVERY.md), neither of which involves the website at all.
