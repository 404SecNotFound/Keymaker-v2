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

All signatures are FIPS 205 pure mode (no pre-hash) with an empty context
string, made with `@noble/post-quantum` 0.7.1 `keygen()` and `sign()` at their
defaults. Node's bundled OpenSSL 3.5.9 (Node 22.23.5) also accepted the A and
128s signatures and rejected B's signature under key A when they were made.

**Append-only.** A vector is a promise that a signature made on a particular
day still verifies. Never regenerate or edit a file here. Add new files beside
the old ones, add a line for each to `SHA256SUMS` with
`sha256sum <file> >> SHA256SUMS` from this directory, and add the name to the
test's expected list. The test hashes every file against `SHA256SUMS` and fails
on any file that is not listed. An existing line never changes.
