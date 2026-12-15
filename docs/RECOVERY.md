# Recovering a Keymaker file without Keymaker

**Print this page and keep it with your backups.**

If you are reading it because the Keymaker site is gone, the repository has
disappeared, or you no longer trust the copy in front of you — that is what
this page is for. Your data is not tied to the app that produced it.

Everything below uses one small Python file and two mainstream libraries. No
browser, no Node, no npm.

**One honest caveat about "no network".** The *decryption* needs none — the
script and your container are enough. Getting the two libraries onto the
machine is the step that normally reaches a package index, and step 1 says how
to do it without one. If you want a genuinely offline kit, download the wheels
now, while you can, and store them beside the backup.

If nothing has gone wrong yet and you are reading to find out how the whole
thing works, [WALKTHROUGH.md](WALKTHROUGH.md) is the illustrated version — a
first encryption through to this page's procedure. This one is the emergency
card: shorter, printable, and assuming the worst.

---

## What you need

| | |
|---|---|
| The encrypted file | `something.keym`, the text form starting `keym2:` or `KEYM1:`, or a `.wav` from the Audio tab |
| The password | Exactly as typed, including spaces and accents |
| The key file | **Only if one was used** — the container will tell you |
| Python | 3.10 or newer |
| Two libraries | `cryptography` and `argon2-cffi` |
| The recovery scripts | `reference/keym2.py` **and** `reference/keym.py` |

Nothing else. In particular you do **not** need this repository's application,
its dependencies, or any part of the JavaScript.

**There are two scripts because there are two generations of the format.**
`keym2.py` reads everything Keymaker writes today: **v3**, the current default,
**v4**, which it writes when asked to hide the length of what is inside, and
**v2** before them. `keym.py` reads **v1**, which came first. All four stay
readable forever; neither script reads the other's generation, and step 2 tells
you which one you have. Keep both — an old backup needs the old script, and *old
backups are the ones most likely to need this page.*

You do not need to work out whether you have v2, v3 or v4. `keym2.py` reads all
three and says which it found; the distinction matters to the format, not to you.

**If you enrolled a passkey, it will not help you here.** A passkey is quick
access, not a backup. It only answers at the website it was created on, so if
you are reading this page it is already unavailable — and no script can stand in
for it, because the secret lives in the authenticator rather than in the file.
Use the password, or the recovery shares. Keymaker refuses to write a container
that a passkey is the only way into, precisely so that this paragraph always has
something to point you at.

**If you are choosing a passkey for a backup that has to last,** treat its slot
as a convenience and never as the way back in. What the slot stores comes from a
secret the authenticator returns. How that secret is protected between the
browser and the authenticator, and inside Apple, Google or Microsoft passkey
sync, depends on the platform. This project has not verified those channels, and
to our knowledge they use classical key agreement. That is not a claim that they
are exposed and not a claim that they are fine. It is unchecked. For a backup you
want to open in many years, prefer a roaming hardware security key over USB or
NFC, whose secret does not pass through a sync service, and keep a passphrase
slot or recovery shares beside it. Not every key supports the WebAuthn PRF
extension Keymaker needs. Enrolment fails with a message if yours does not.

The refusal above matters here too. It guarantees a way in that does not depend
on the passkey, so you can lose the key, or stop trusting it, without losing the
backup. It does not make the passkey slot harder to open for someone who holds
both the file and the key's secret. That rule is in
[FORMAT-V2-DESIGN.md](FORMAT-V2-DESIGN.md), section 4.7.

---

## Step 1 — Install the two libraries

```bash
pip install cryptography argon2-cffi
```

The versions these scripts are tested against are in `requirements.txt`, which
ships beside them in the recovery kit:

```bash
pip install -r requirements.txt
```

Those pinned versions are the only ones the project runs. The format uses
standard primitives and nothing specific to either library, so a newer release
should work, and the frozen fixtures in the repository are how you would check:
they must still open. But no test runs against any version except the pinned
one, so treat "should work" as a reasonable expectation rather than a tested
fact. If a newer version fails, install the pinned one.

**Offline.** Both libraries ship wheels you can download in advance:

```bash
pip download -r requirements.txt -d wheels        # now, while you have a network
pip install --no-index --find-links wheels -r requirements.txt   # later, when you do not
```

Storing that `wheels` folder beside your backup is the difference between a
procedure that needs no network and one that only claims to. The recovery kit
carries the scripts and the requirements file; it does not carry the wheels,
because they are platform-specific and would have to be chosen for a machine
nobody can predict.

## Step 2 — Find out which version you have

If your backup is **text**, the first six characters say it outright:

| Starts with | Version | Script |
|---|---|---|
| `keym2:` | v4, v3 or v2 | `keym2.py` |
| `KEYM1:` | v1 | `keym.py` |

**`keym2:` covers v4, v3 and v2 on purpose.** The prefix names the generation,
not the revision, so a backup written today and one written before v3 existed
look identical here — and all of them open with the same script. If you want to know
which one you are holding, `keym2.py inspect` says so.

Note the case. `keym2:` and `KEYM1:` differ by one letter and it is deliberate —
see *Why the prefixes look almost the same* below.

If your backup is a **file**, ask each script in turn. Neither needs a password
and neither can damage the file:

```bash
python3 keym2.py inspect --in backup.keym     # v4, v3 or v2
python3 keym.py  inspect --in backup.keym     # v1
```

The right one prints a description. The wrong one refuses. That is the whole
test — you do not need a hex editor.

A `.wav` from the Audio tab is a file too. Give it to `keym2.py` the same way,
and see *If the backup is a sound file* under Step 4.

## Step 3 — Read what the container says about itself

For a **v3** container — what the app writes today:

```
KEYM v3
  cipher      AES-256-GCM
  container   22dcae81ce97b6d0fd220e0b5cf48625
  table mac   9e2aa9e87e0f1dce... (unverified: needs a secret)
  slots       1
  slot 0       type 0x00 (passphrase)
    kdf         Argon2id, t=3 m=65536KiB p=4
    key file    not used
    salt        84e893d5eccecf1a...
  chunks      1 (75 plaintext bytes)
```

`container` is an identifier for this backup, not a secret; every copy of the
same backup shows the same one. `table mac` protects the list of ways in
(below). It says `unverified` here because checking it needs the password or the
shares, and `decrypt` checks it for you. A v2 container has neither line.

For a **v1** container:

```
format          KEYM v1
key derivation  Argon2id
                time cost 3, memory 64 MiB, parallelism 4
cipher          AES-256-GCM then ChaCha20-Poly1305 (chained)
key file        not used
salt            32 bytes
nonces          2 x 12 bytes
header          71 bytes (authenticated as AAD)
ciphertext      75 bytes
```

Either way this needs no password. The container states its own parameters —
that is the point of the format — so you can confirm you have the right file,
and whether a key file is required, before doing anything else.

Those values are authenticated: if decryption later succeeds, they were not
tampered with. Until then, treat them as claims the file makes about itself.

**About `slots`.** A v4, v3 or v2 container can hold up to eight ways of unlocking the
same data, and any one of them opens it. Containers written by the app have one
for the password, plus one for recovery shares or a passkey if either was set
up when it was made. If yours says more than one, any of the secrets listed will
work, and you only need one of them.

## Step 4 — Decrypt

```bash
python3 keym2.py decrypt --in backup.keym --out recovered.txt     # v4, v3 or v2
python3 keym.py  decrypt --in backup.keym --out recovered.txt     # v1
```

You will be prompted for the password. Add `--key-file mykey.bin` if step 3
reported one was required. Omit `--out` to print to the terminal. Give `--out`
a new file name: naming the backup itself is refused, so it cannot be replaced by
its own plaintext.

The output is written to a private temporary file beside `--out` and renamed
into place, so an existing file at `--out` is never left half-written. If the
run is killed (SIGTERM, SIGHUP, SIGKILL, power loss) or interrupted twice, a
file named `.keym-<random>.tmp`, mode 0600, may remain beside the output and may
hold plaintext; delete it. A single Ctrl-C removes it.

**Do not pass `--password` on the command line** unless you have a reason to.
It lands in your shell history and is visible to every other user on the
machine while the key derivation runs — seconds, for Argon2id.

### With recovery shares

Check the number of strips required and whether you also need a password or
key file. On a trusted offline device you can enter the strip codes directly
in Keymaker under Decrypt. Use Verify only to test access without displaying
or saving the plaintext.

**Protect the combined codes.** Together they may open the backup. Keep them
out of shared folders, cloud sync, shell history and command arguments. For
the reference tool, create a private local folder accessible only to your
account before writing anything. On macOS or Linux, set `umask 077` in the
shell that will create the files. Use an offline editor without sync or
automatic backups. Save the required `KMSHARE2:` or `KMSHARE1:` codes in
`shares.txt`, one per line. Protect the recovered plaintext in the same way.
Remove the temporary file and any editor copies after recovery. Deletion
cannot guarantee erasure of previously written copies.

```bash
python3 keym2.py decrypt --in backup.keym --shares-from shares.txt --out recovered.txt
```

**If the strips need the password as well.** A backup can be made so that the
strips open it only together with the password, and never alone. `inspect`
then says `password and share set, both needed`, and the command above asks
for the password after reading the strips. If the password also requires a
key file, add `--key-file` followed by the path to the original file. Keep
that file separate from the strips.

**If each strip has two codes**, the second is the backup itself, a line
starting `KMPART2:1/1:`. This replaces the separate copy of the backup.
Any password and key file requirements still apply. Save that line from
any one strip in a file called `parts.txt`, turn it back into the backup file,
then use the command above on it:

```bash
python3 keym2.py join --in parts.txt --out backup.keym
```

**Which strips go with which backup.** Every strip for the same backup begins
with the same two groups after `KMSHARE2:`, for example `KMSHARE2:47S0-JZGX-`.
That is the backup's *set code*, and `inspect` prints it on the line `set code`.
A strip that begins with a different code belongs to a different backup.

No password is asked for. Case, spaces and hyphens inside a code do not matter,
lines starting with `#` are ignored, and it does not matter which strips you
use or in what order. If it reports `decryption failed`, you have fewer strips
than the backup needs, or one of them was mistyped. `--share KMSHARE2:…`,
repeated once per strip, also works, but like `--password` it leaves the codes
in your shell history.

### If the backup is a sound file

The app's Audio tab can pack a backup into a `.wav` file. `keym2.py` reads that
file directly, so the commands are the ones above with the sound file in place
of `backup.keym`:

```bash
python3 keym2.py inspect --in keymaker-audio.wav                       # a WAV from the Audio tab
python3 keym2.py decrypt --in keymaker-audio.wav --out recovered.txt   # a WAV from the Audio tab
```

To keep the backup itself beside the sound file, or to hand it to another
tool, write it out on its own. No password is needed for this:

```bash
python3 keym2.py unpack-audio --in keymaker-audio.wav --out backup.keym
```

It has to be the original WAV. A copy saved as MP3, AAC or Ogg, or sent
through an app that re-encodes sound, has lost the backup for good, and
`keym2.py` says which kind of file it is instead of asking for a password. A
FLAC or AIFF copy still holds it, once converted back to a 16-bit WAV at its own
sample rate. A WAV that never held a backup gets `no hidden Keymaker data was
found`. None of these messages is about what you typed.

---

## If the web app said the backup was too large

That limit belongs to the web app, not to your backup and not to the format.
In most browsers a tab has to hold the container and the recovered file in
memory at once, so the app stops at 100 MB. A desktop Chromium browser, such as
Chrome or Edge, opens a backup of up to 1 GB and saves it to a file you choose,
so a backup between 100 MB and 1 GB may open there. Firefox and Safari have no
save dialog and stay at 100 MB. An older KEYM v1 or IttyBitz backup is one block
by format and stays at 100 MB in every browser. `keym2.py` has no size limit of
its own, and the steps above are the whole procedure regardless of how big the
file is.

It does read the whole backup into memory, and that is why the app's streamed
limit is 1 GB and no more. Measured on one machine (4 cores, 15 GB of RAM) with
the default settings (Argon2id and AES-256-GCM), `keym2.py` decrypted a 150 MiB
backup in under a second at a peak of about 640 MiB, and a 1 GiB backup in about
six seconds at a peak of about 4.1 GiB. Both recovered the original bytes
exactly. That is roughly four times the file size, so budget at least that much
free memory, and use a machine with room for it rather than the smallest one to
hand. The times are for one run each and do not include typing the password.

Nothing else changes. Same command, same password, same output.

## If it does not work

The error is deliberately vague: *"decryption failed"* covers a wrong
password, a wrong key file, and a corrupted file alike. That is intentional —
a tool that distinguished them would help an attacker who has your file but
not your password. It does mean you have to diagnose it yourself.

One failure is not vague, because it is not about your password at all. If the
script says *"this machine could not provide the resources (about … MiB of
memory)"* and exits with status 3, the backup asks for more memory, or for more
threads to use it, than this machine could give, so what you supplied could not
be fully checked here. That does not mean the password is wrong or that the file
is damaged. Run the same command on a machine with more free memory. If a backup
has more than one way in, this message is given only when none of them opened
it, and not when one of them did and the file then failed to open.

The exit status says which kind of failure it was, and the two scripts do not
number every case alike. `keym2.py`: 0 means it worked, 1 means it refused (a
wrong password, a damaged file, a missing input, or an `--out` that names a file
the command is reading), 2 means the command line itself was wrong or the script
hit an internal error it has no message for (it says so), and 3 is the one above.
`keym.py`: 0 means it worked, 1 means it refused for any of those reasons, and an
unexpected failure also ends in 1, after Python's own traceback; 2 means the
command line itself was wrong, and 3 is the one above. Both end in 130 when you
interrupt them with Ctrl-C. Writing a new backup with either can end in status 3
too, with a message that says nothing was written, and leaves an existing `--out`
as it was; lower `--memory-kib` or `--parallelism` (the failure may be either),
or use another machine. `--help` lists the statuses.

Work through these in order:

1. **Are you running the right script?** A v1 file in `keym2.py`, or the
   reverse, fails exactly like a wrong password. Re-run step 2.
2. **Is a key file expected?** Run `inspect`. If it says `required` and you do
   not have it, the password alone will never work.
3. **Is the password exactly right?** Case, spaces, and trailing newlines all
   matter. If you stored it in a password manager, copy rather than retype.
4. **Unicode in the password?** Keymaker normalises to NFC before deriving the
   key, and so do both scripts, so a password containing accented characters
   works across platforms. A password typed on a different keyboard layout may
   still differ in ways that look identical on screen.
5. **Is the file intact?** Compare its size against the copy you originally
   made. A truncated or re-encoded container file, one that passed through a
   text editor or a chat app that "helpfully" fixed its encoding, will fail
   authentication even with the correct password.
6. **Text form pasted correctly?** The prefix and every character after it must
   be present. Line breaks are fine; missing characters are not.
7. **Is the backup a sound file?** A problem with a WAV is reported in words
   about the file, never as `decryption failed`, and an `.mp3`, `.ogg` or `.m4a`
   copy is named as such. See *If the backup is a sound file*. Only damage
   inside the hidden backup itself reaches `decryption failed`, as it would in
   any other damaged file.

If `inspect` fails under *both* scripts, the file is not a KEYM container —
check you have the right one, and that it was not renamed from something else.

### Why the prefixes look almost the same

`KEYM1:` and `keym2:` differ by more than the digit, and the lowercase `k`
is the part that matters. A binary container starts with the four bytes `KEYM`,
so v1's text prefix is indistinguishable from a raw container in its first four
bytes — software that checked only those got it wrong, and did so confusingly.
`keym2:` starts with lowercase `k`, which no binary container ever does, so one
byte separates the two encodings.

The consequence for you: **`keym2:` is case-sensitive.** A backup rewritten as
`KEYM2:` by something that "tidied" it will not be recognised. Change it back to
lowercase and it will.

---

## Why this works, and why it should keep working

Keymaker's formats are specified byte by byte — v1 in [`FORMAT.md`](FORMAT.md),
v2 in [`FORMAT-V2-DESIGN.md`](FORMAT-V2-DESIGN.md), and v3 and v4 as short changes to v2 in [`FORMAT-V3-DESIGN.md`](FORMAT-V3-DESIGN.md) and [`FORMAT-V4-DESIGN.md`](FORMAT-V4-DESIGN.md). Each recovery script was
written from its specification alone, without reference to the application's
source. Both are tested against the real implementation on every push — v2 by
comparing the *bytes* the two produce, not merely by checking they can read each
other — so they cannot silently diverge.

That gives you two independent implementations of each documented format. If one
is unavailable or untrustworthy, the other decrypts your data — and if both
vanished, the specification is enough to write a third.

This is the property that matters for a backup you may not open for a decade:
your data depends on a **documented format**, not on a particular program
continuing to exist.

## Check a download against a hash you wrote down

Your backup does not need this section. It is for the day you fetch `keym2.py`
or a Keymaker release from somewhere and want to know it is the one that was
published.

Releases are signed with Sigstore ([VERIFYING.md](VERIFYING.md)), and those
signatures use elliptic-curve cryptography that a large enough quantum computer
could one day forge, including over altered files presented as an old release.
Someone verifying that release for the first time, years from now, could be
shown a forgery that passes. A hash you wrote down earlier is not a signature,
so no break in signatures can change it.

**Do this once, now.** Verify a release as VERIFYING.md describes. Then, in the
folder that holds the `SHA256SUMS` you verified, run:

```bash
sha256sum SHA256SUMS
```

It prints one line. That line is 64 hex digits, two spaces, then `SHA256SUMS`. Copy that line
exactly onto your printed copy of this page, or onto a card kept with the recovery
kit. Write the release tag beside it, so you know which release the line names.

**Later, before you trust a download.** Unpack the release tarball and go into
the unpacked folder, the one that holds `SHA256SUMS` beside `index.html`. Test
that copy, because it is the one the file check reads. Type the line you
recorded into a file called `anchor.txt` in that folder, and run:

```bash
sha256sum -c anchor.txt
```

`SHA256SUMS: OK` on its own means it is the file you verified. Anything else
means stop, and nothing checked against that file can be used. That covers a
`FAILED` line, a warning, an error, and an `OK` that arrives with a warning,
which means `anchor.txt` holds a stray line. A mistyped digit gives the same
`FAILED` as an altered file, so check your typing before you suspect the file.
A slip elsewhere in the line gives a different message, such as "no properly
formatted checksum lines found". An editor that saves Windows line endings or a
byte order mark can cause the same messages.

Only after `OK`, run `sha256sum -c SHA256SUMS` in that same folder. It checks
every file of the release against the manifest. Run anywhere else it fails on
every line, because the paths in the manifest are relative to the unpacked
folder. A release also publishes a separate copy of `SHA256SUMS` beside the
tarball. Checking that copy says nothing about the one inside the tarball, so
check the one you are about to rely on.

On macOS, use `shasum -a 256` in place of `sha256sum` in all three commands.
For the handwritten line, run `shasum -a 256 -c anchor.txt`. Stop if the
command prints nothing, even if it exits successfully.

What this does not do:

- It only helps for a release you verified yourself before you wrote the hash
  down. A hash of a file you never verified records only what you happened to
  have.
- It protects nothing if the record itself can be replaced. Keep it on paper, in
  more than one place, where someone who can alter your downloads cannot also
  reach it.
- It says this is the file you verified, not that the release is good. It names
  one release, so a newer one needs its own verification and its own line. The
  check rests on SHA-256 preimage resistance, which quantum search reduces but
  does not break.

---

## The primitives, for anyone writing their own

Shared by both versions:

| Layer | Standard |
|---|---|
| Key derivation | Argon2id (RFC 9106) or PBKDF2-HMAC-SHA-256 (RFC 8018) |
| Ciphers | AES-256-GCM (NIST SP 800-38D), ChaCha20-Poly1305 (RFC 8439) |
| Subkey split, chained mode | HKDF-SHA-256 (RFC 5869) |
| Password encoding | NFC-normalised, UTF-8 |

Where they differ:

| | v1 | v2, v3 and v4 |
|---|---|---|
| HKDF labels | `keymaker-aes`, `keymaker-chacha` | `keymaker-v2-aes`, `keymaker-v2-chacha`; the slot wrap uses `keymaker-v2-slot-aes` and `keymaker-v2-slot-chacha` |
| Key file | Raw bytes appended after the password bytes | SHA-256 of `"keymaker.v2.keyfile" ‖ bytes`, then length-prefixed alongside the password |
| Payload key | Derived from the password directly | A random 32-byte master key, carried in each slot sealed under a key derived from that slot's secret |
| Payload | One AEAD invocation over the whole plaintext | 1 MiB chunks, counter nonces, the last chunk flagged |
| Authentication | The whole header is AAD on every AEAD layer | The core header is AAD for every chunk: 8 bytes in v2, 24 in v3 (which adds a random 16-byte container id). Each slot's wrap adds its own 48-byte record. v3 also stores an HMAC-SHA-256 over the core header and the whole slot table, keyed from the master key (HKDF info `keymaker.v3.slot-table`). v4 keeps v3's header and MAC and pads the payload (FORMAT-V4-DESIGN.md). |

All standard, all implementable from public specifications.

---

*Keymaker is a fork of [IttyBitz](https://github.com/seQRets/ittybitz), GPL-3.
This page and the recovery scripts may be copied freely.*
