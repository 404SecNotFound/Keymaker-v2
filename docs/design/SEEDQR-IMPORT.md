# SeedQR import

## Using the reader

Before typing or scanning, read the red warning above the word grid and
in the import dialog. Use an air-gapped computer booted from a clean,
verified system image (a “golden image”). Disconnect Ethernet and disable
wireless connections. Keymaker cannot verify that the machine is isolated
or that the image is trustworthy.

In **Encrypt → Seed phrase**, choose **Import SeedQR** and show one symbol
to the camera or choose an image. Standard is the default. The dialog
shows a count and asks before changing the grid, even if the grid is empty.
Cancel or Escape keeps the old entry. A confirmed import replaces it with
English words in their original order. The grid starts blurred. Review the
words in private before encrypting.

After a Compact import, compare every word in order with your original.
Tick the box in the grid only if they all match. Keymaker generates the
checksum, so even a different code can produce a valid phrase. The guided
Next button and encryption both wait for this comparison. Editing a word,
switching editors, replacing the phrase or importing it again resets the
confirmation, even if the words end up identical. To start over in Text,
clear the field or use **Wipe now**.

The image carries the seed in the clear. Anyone who can see it can read it.
A camera preview can be visible to bystanders. Picking a file does not erase
that file, a camera roll, a synced copy or a screenshot. Use only synthetic
data in the unsigned offline prototype.

## Input contracts

| Choice | Accepted input | Check |
|---|---|---|
| Standard | 48, 60, 72, 84 or 96 ASCII digits | Four digits per zero-based index, 0000 through 2047. Validate the resulting English BIP-39 checksum before offering the words. |
| Compact | One binary byte-mode segment of 16 or 32 bytes | Interpret the raw bytes as entropy. Append the high 4 or 8 bits of SHA-256 to form 12 or 24 words. |

Standard matches every length the existing exporter writes. No trimming,
numeric coercion, guessing missing zeroes, or override of a bad scanned
checksum. The separate typed-word confirmation policy is unchanged.

Compact has no marker or embedded checksum. Any binary value of the right
size can yield a valid phrase, including a different code or a misread.
The reader never falls back from Standard to Compact. Even in Compact mode
it declines printable UTF-8 text, which means some otherwise valid binary
patterns require manual entry. The dialog and grid distinguish a generated
checksum from a checked one. Neither format identifies the original wallet
or encodes a separate passphrase. Only English is supported. Check the
source language and every word yourself.

## Data lifetime

- The dedicated single-symbol reader gets bytes from jsQR. A text-only
  detector can lose invalid UTF-8, embedded zeroes or entire byte segments.
  A second scan after masking the first symbol refuses an additional
  detectable code. Always isolate one code, since a photo may hide others.
- An open import arms the lock. Pending words stay in the dialog until
  confirmation. Only the word count and fixed messages are displayed.
  Closing the dialog clears the pending array and aborts the read. The
  camera stops on a result, cancellation, hiding the page or unmount.
- The reader resets its file input, closes the bitmap, clears pixel and
  decoded byte arrays, and releases its canvas. BIP-39 validation clears
  packed entropy and digest buffers on exit. JavaScript strings, browser
  internals, decoder internals and garbage collection prevent guaranteed
  erasure of every copy.
- Confirmation enters the grid through the explicit SeedQR branch of
  `handleTextSecretChange`. It clears prior reveal and checksum confirmation
  choices and uses the grid's existing write path. A wipe or new operation
  invalidates a late result. Plain text stays literal. Decrypt still handles
  container, paper and share scans separately. The backup format, worker,
  primitives, password rules and export format are unchanged.

## Local checks

Install the [offline dependencies](../../offline/README.md), including
the Python reader dependencies and all three Playwright browsers. Run
the following from the repository root.

```sh
export NEXT_TELEMETRY_DISABLED=1 KEYMAKER_BASE_PATH=/Keymaker-v2
export KEYMAKER_BUILD_ID="$(git rev-parse HEAD)"
npm run typecheck
npm run test:seed-seal-gate
npm run test:seed-paste-guard
npm run test:camera-progress
npm run build
npm run build:offline
npm run test:browser -- seedqr-import.spec.ts --project=chromium --project=firefox --project=webkit
npm run test:offline-ui
```

The [browser tests](../../tests/browser/seedqr-import.spec.ts) draw synthetic
symbols, including [fixed binary matrices](../../tests/browser/compact-symbols.ts).
They use a synthetic video stream. No physical camera is needed. The end-to-end
cases use the app's own Standard PNG and a fixed 32-byte Compact symbol.
Each encrypts, downloads the binary backup and compares it with the
displayed container.
Verification reselects that download and produces no plaintext. A separate
clean context reopens the file with verification off and compares the restored
bytes and SHA-256 with the original. The offline run compares the same
download with the Python reader. It blocks HTTP(S) in every context.
WebKit keeps file access enabled.

A phone-size viewport does not exercise the system camera, image picker or
device backgrounding. Physical device checks remain separate.
