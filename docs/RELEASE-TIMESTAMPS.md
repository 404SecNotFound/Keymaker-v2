# Check a release timestamp

An optional `RELEASE-STATEMENT.ots` lets you check that the release bytes
existed by a particular Bitcoin block. The block date is approximate.
Compare it with the time you care about. A recent proof for an old release
only establishes existence by that later block. Anyone can timestamp data.
You still need to [verify the release signature](VERIFYING.md) and decide
which version you trust.

This is a command-line check of **public release assets**. Keep backups,
seed phrases, wallet files and signing keys away from this process. Nothing
runs in the Keymaker app.

## Verify a downloaded proof

1. Start in a trusted source checkout, separate from downloaded files. Obtain
   the expected tag and its full 40-character lowercase commit ID from a
   source you trust. For an annotated tag use the commit it points to. Check
   against your release records if you have them.
2. In a separate directory keep the original `keymaker-vX.Y.Z.tar.gz`,
   `SHA256SUMS`, `SHA256SUMS.sigstore` and `RELEASE-STATEMENT.ots`. Follow
   the release's Sigstore instructions for that exact tag on the downloaded
   manifest. Stop if authentication fails. Leave the archive compressed.
3. Use a trusted installation of Node.js and the
   [OpenTimestamps client](https://github.com/opentimestamps/opentimestamps-client)
   on your PATH. The tested Python client is 0.8.0 with opentimestamps 0.5.0.
   Verification uses your configured, synced Bitcoin Core mainnet node. A
   pruned node works. No wallet is needed. The helper disables calendar
   lookups and the timestamp cache during verification.
4. Set `TAG`, `COMMIT` and `ASSETS` to the expected tag, commit and directory.
   From the checkout run

   ```sh
   node scripts/release-timestamp.mjs verify "$TAG" "$COMMIT" "$ASSETS"
   ```

Accept a timestamp only on exit code 0 with a verified block height and
UTC date. An absent proof, incomplete receipt, unavailable node or failing
check leaves the timestamp unverified. The original signature and file
checks remain available independently.

The helper checks the archive against `SHA256SUMS` in memory and reconstructs
[the canonical release statement](PQ-RELEASE-SIGNATURE.md#111-what-is-signed)
from the fixed repository `404SecNotFound/Keymaker-v2`, expected tag, commit
and SHA-256 of both files. It requires a SHA-256 proof for those exact
statement bytes. It ignores any supplied statement. Reusing that encoding
makes no claim that a post-quantum signature exists. The helper does not
check the Sigstore identity or fetch the tag.

## Create the proof after publication

The release owner can do this separately from signing and publishing.
Use a private working directory on a filesystem supporting hard links.
Start with the authenticated assets and pinned identity above, with no
timestamp yet. Keep the verified bytes unchanged throughout. Only the
following two commands opt in to public [calendar services](https://opentimestamps.org/).

```sh
node scripts/release-timestamp.mjs stamp "$TAG" "$COMMIT" "$ASSETS" --allow-calendars
```

The client sends a randomized commitment to its default calendars. The
services can observe request timing and network metadata. Keep
`RELEASE-STATEMENT.pending.ots` locally. It provides no verified date.
After the calendars have had time to anchor the commitment, run

```sh
node scripts/release-timestamp.mjs upgrade "$TAG" "$COMMIT" "$ASSETS" --allow-calendars
```

Upgrade uses a temporary copy and the client's default calendar allowlist.
It checks the result against Bitcoin Core before creating
`RELEASE-STATEMENT.ots`. If confirmation is pending, retry upgrade later
with the same receipt. Existing files are never replaced.

Run the verification command again from a clean directory with copies of
the authenticated assets and final proof. Check the block against your
release timeline. Attach only the final proof as a new asset on that exact
release where permitted. Re-download it and repeat verification.
[Immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)
lock the asset set. If locked, keep the proof separately with the release
records. Never unlock, replace or reissue a release to add a timestamp.
The helper has no upload step. The signing and publishing jobs have no
calendar dependency.

## Rehearse without a network

`npm run test:release-timestamp` uses the frozen v9.9.7 synthetic archive
and a simulated client boundary. CI runs this test without installing
OpenTimestamps.

For an optional integration test, use an isolated Python 3.12 environment
with [opentimestamps-client 0.8.0](https://pypi.org/project/opentimestamps-client/0.8.0/)
and [opentimestamps 0.5.0](https://pypi.org/project/opentimestamps/0.5.0/)
installed. From the checkout on macOS or Linux run

```sh
python -I scripts/release-timestamp-rehearsal.py
```

The exercise uses the real client and proof format with simulated calendars
and a synthetic block header. The client process denies socket access.
The exercise covers incomplete confirmation, a false Merkle root, successful
upgrade and separate verification, changed commit, altered gzip header, trailing data and
a pending receipt presented as a final proof. It cannot establish a live
Bitcoin timestamp.
