# SLH-DSA test vectors

Test vectors for `scripts/verify-pq-signature.mjs`, checked by
`npm run test:pq-signature`.

**Every key here is a throwaway test key. None of them is, or ever was, a
release key.** The secret keys existed only in the memory of the process that
generated them and were discarded when it exited. Nothing in this directory can
sign anything new.

| File | What it is |
|---|---|
| `manifest.txt` | A small manifest in `SHA256SUMS` format. The hashes are of fixed strings, not of real files. |
| `slhdsa-sha2-256s-a.pub.pem` | Throwaway SLH-DSA-SHA2-256s public key A (SubjectPublicKeyInfo, RFC 9909). |
| `slhdsa-sha2-256s-a.sig` | Raw signature over `manifest.txt` by key A. The good vector. |
| `slhdsa-sha2-256s-b.pub.pem` | Throwaway SLH-DSA-SHA2-256s public key B. |
| `slhdsa-sha2-256s-b.sig` | Raw signature over `manifest.txt` by key B. Valid under B, must fail under A. |
| `slhdsa-sha2-128s.pub.pem` | Throwaway SLH-DSA-SHA2-128s public key. The verifier must refuse it. |
| `slhdsa-sha2-128s.sig` | Raw signature over `manifest.txt` by the 128s key. Valid under that key, must fail under A. |
| `release-v9.9.9-SHA256SUMS.txt` | A fake `SHA256SUMS` for the fake tag `v9.9.9`. The hashes are of fixed strings, not of real files. |
| `keymaker-v9.9.9.tar.gz` | A fake tarball for `v9.9.9`: two lines of text saying so. Not gzip, not a release. |
| `release-v9.9.9.statement` | The section 11.1 release statement for `v9.9.9`, repository `404SecNotFound/Keymaker-v2`, fake commit `9999…9`, over the two files above. |
| `slhdsa-sha2-256s-c.pub.pem` | Throwaway SLH-DSA-SHA2-256s public key C. The "expected" key of the statement vectors. |
| `release-v9.9.9.statement.c.slhdsa` | Raw signature over `release-v9.9.9.statement` by key C. A good signature, key, tag, repository and hashes for the section 11.4 verifier, which passes steps 1 to 7 and the tarball hash of step 8 with it. It does not pass step 8 as a whole: the `v9.9.9` tarball is two lines of text, which the reader of the tarball refuses. The vector that passes every step but Sigstore is the `v9.9.7` one below. |
| `slhdsa-sha2-256s-d.pub.pem` | Throwaway SLH-DSA-SHA2-256s public key D, the "attacker". |
| `release-v9.9.9.statement.d.slhdsa` | Raw signature over `release-v9.9.9.statement` by key D. Valid under D. With D's key supplied and C's fingerprint expected, the verifier must fail at the fingerprint step. |
| `release-v9.9.8-SHA256SUMS.txt` | A fake `SHA256SUMS` for the older fake tag `v9.9.8`. |
| `keymaker-v9.9.8.tar.gz` | A fake tarball for `v9.9.8`. Not gzip, not a release. |
| `release-v9.9.8.statement` | The release statement for `v9.9.8`, fake commit `8888…8`, over the two `v9.9.8` files. |
| `release-v9.9.8.statement.c.slhdsa` | Raw signature over `release-v9.9.8.statement` by key C. The replay control: valid, but must fail when `v9.9.9` is expected. |
| `slhdsa-shake-256s-e.pub.pem` | Throwaway SLH-DSA-SHAKE-256s public key E. The verifier must refuse it. |
| `release-v9.9.9.statement.e-shake.slhdsa` | Raw signature over `release-v9.9.9.statement` by key E. Valid under E, and the same 29,792-byte length as a SHA2-256s signature, so only the parameter set differs. Must fail under C. |
| `release-v9.9.7-SHA256SUMS.txt` | The `SHA256SUMS` of the frozen full-success vector for the fake tag `v9.9.7`: five files, one of them with a name over 100 bytes inside the archive. The hashes are of the real bytes packed in the tarball. |
| `keymaker-v9.9.7.tar.gz` | A real tarball for `v9.9.7`, written by GNU tar 1.35 and gzip 1.12 with the flags of `release.yml`'s Package step as they were on that day (`--sort=name --owner=0 --group=0 --numeric-owner --mtime='UTC 1970-01-01'`, then `gzip -n -9`). Files mode 0644, directories 0755. It holds the five files of the manifest, `SHA256SUMS`, a `SHA256SUMS.sigstore` and an empty `.nojekyll`. The step 8 reader passes it. |
| `release-v9.9.7.statement` | The release statement for `v9.9.7`, fake commit `7777…7`, over the two `v9.9.7` files above. |
| `slhdsa-sha2-256s-f.pub.pem` | Throwaway SLH-DSA-SHA2-256s public key F, the key of the `v9.9.7` vector. |
| `release-v9.9.7.statement.f.slhdsa` | Raw signature over `release-v9.9.7.statement` by key F. Together with the four files above, the one vector that passes all of step 8 on bytes a real `tar` wrote. |

All signatures are FIPS 205 pure mode (no pre-hash) with an empty context
string, made with `@noble/post-quantum` 0.7.1 `keygen()` and `sign()` at their
defaults. Node's bundled OpenSSL 3.5.9 (Node 22.23.5) also accepted the A and
128s signatures and rejected B's signature under key A when they were made.

The release-statement vectors (keys C, D and E and their signatures) were made
the same way on 2026-12-03, with the statements built by
`scripts/pq-statement.mjs`. Before any file was written, each signature was
accepted under its own key by both `@noble/post-quantum` and Node's bundled
OpenSSL 3.5.9 (`crypto.verify`, Node 22.23.5).

The `keymaker-v9.9.9.tar.gz` and `keymaker-v9.9.8.tar.gz` files are not
archives, and the section 11.4 verifier now reads the tarball (step 8), so a
run over them stops there. They still serve every control that fails earlier.
Most tests that must get past step 8 build a small release in memory instead,
with `scripts/release-tarball-testkit.mjs`, and sign its statement with a key
made in that process and then dropped.

The `v9.9.7` vector is the exception, and exists so that a tarball a real `tar`
wrote is part of the frozen corpus. `release.yml` has since gained
`--mode=go-w --format=gnu`; under umask 022 they add no byte, which was checked
by unpacking this tarball and packing it again with them (the same SHA-256). It was made on 2026-12-05: the tree was
built in a temporary directory, packed with the command above, and the
statement was signed with a fresh key F that was then discarded. The signature
was accepted under key F by both `@noble/post-quantum` and Node's bundled
OpenSSL 3.5.9 before any file was written. It cannot be regenerated byte for
byte, because `sign()` at its defaults is hedged and uses fresh randomness: the
committed files are the vector, and that is why they are never rewritten. It
is run with `--no-sigstore`, because a Sigstore bundle can only come from a
live signing run. The `SHA256SUMS.sigstore` packed in its tarball is a one-line
placeholder that says so, not a bundle, and nothing in this directory is a real
Sigstore bundle.

**Append-only.** A vector is a promise that a signature made on a particular
day still verifies. Never regenerate or edit a file here. Add new files beside
the old ones, add a line for each to `SHA256SUMS` with
`sha256sum <file> >> SHA256SUMS` from this directory, and add the name to the
test's expected list. The test hashes every file against `SHA256SUMS` and fails
on any file that is not listed. An existing line never changes.
