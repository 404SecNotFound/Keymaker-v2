# A backup, end to end

From an empty browser tab to a file you can still open in ten years with no
website, no app, and no npm.

This is the long version, with pictures. Two shorter documents sit either side
of it: [RECOVERY.md](RECOVERY.md) is the one-page emergency card — print that
one and keep it with your backups — and [VERIFYING.md](VERIFYING.md) is how you
check that the copy of Keymaker in your browser is the one this repository
built.

Everything below is executed on every change. See [what keeps this page
true](#what-keeps-this-page-true) at the end, because a walkthrough nothing
runs is a walkthrough that stopped being correct some time ago and did not
mention it.

---

## Make and verify a file backup

On **Encrypt**, turn on **Guide** and choose **File**. Drop a file onto the
tray or use **Browse files**. On a phone, tap the folder icon. The circuit
follows each operation automatically. You can pause it at any time.

![File selection and the automatic encryption circuit](screenshots/file-guide-tray.png)

Choose **Set passphrase**, enter your passphrase and select **Review backup**.
Check the filename and access method, then choose **Encrypt & save**. If a
save dialog appears, finish saving there. If the page says **Download started**,
wait for the download to finish and locate the new `.keym` file.

![Download started and the next action to verify the saved file](screenshots/file-guide-saved.png)

Stay in this tab. Choose **Verify saved backup**, select the file you just
saved and enter the same passphrase. Leave **Verify only** on and choose
**Verify backup**.

![A matching SHA-256 fingerprint and the verified shield](screenshots/file-guide-matched.png)

**Saved backup verified** means the file opened, its contents authenticated
and its SHA-256 fingerprint matched the encrypted backup made in this session.
Verification discards the decrypted contents. To restore them, open the file in
**Decrypt** with **Verify only** off.

### Keep a spare on another drive

After **Saved backup verified**, choose **Make a spare copy**. Use **Download
spare** or copy the encrypted file with your file manager. For large backups
Keymaker offers the file manager route. Keep the original in place.

Once the copy finishes, choose **Check saved copy** and pick the file on the
other drive. Keymaker compares the size and full SHA-256 of the encrypted file
against the verified backup. Selecting the original also gives a match. Check
the storage location yourself. The spare uses exactly the same recovery
materials. Test a real restore separately, ideally in a fresh session.

### Check your printer before printing a recovery kit

Open **Recovery → Test your printer**. Print the sample sheet at actual size.
Measure the 50 mm line and photograph the QR code. Use **Check test photo** to
check readability. The sample contains no backup and leaves the recovery
checklist unchanged.

For a backup created in Text or Seed phrase mode, the paper preview uses the
finished encrypted size. Keep every backup code. If the preview says
**Instructions only**, keep the encrypted file. Recovery strips are separate.
The preview shows when each strip also carries a copy of the backup. Check the
real printout in **Recovery** and rehearse the required unlock method.

### If verification stops

Keep your original file and any backups while you check.

| What you see | What to do next |
| --- | --- |
| **Couldn’t verify this file** | Check the filename and size. Choose **Try again** to correct the passphrase or review the unlock method. Incorrect credentials and a damaged file can produce the same message. |
| **A different backup opened** | Use **Choose another file** to select the original download. Two backups can share a filename and passphrase but have different fingerprints. |
| **This backup opens** | Keymaker authenticated the contents. A new session has no earlier fingerprint to compare. Check the expected size before restoring. |
| **Backup interrupted** | Read the save message, keep the source and retry with a new filename. Avoid overwriting a working backup. |

Choosing another file clears the previous inputs. Keep your credentials
separate from the backup.

## The scenario

You are putting an emergency kit somewhere it will survive you losing your
laptop: where the password-manager master password is, and the recovery codes
for the account everything else hangs off.

It has to be readable by someone in a year, or by you in ten, on a machine that
may not have this website. That last requirement is the one that shapes every
choice below.

---

## Part 1 — Make the container

> **The guide.** On a first visit the page shows one step at a time, with Back
> and Next. It covers the same ground as this part. The screenshots here show
> the whole form at once, which is what you get by switching **Guide** off in
> the top bar. The choice is remembered on that device.

For a file backup, drop the file onto the blue tray, choose the access method,
and select **Encrypt File**. Once the encrypted file is on disk, choose
**Test saved copy** and select that file again. Enter its credentials and
select **Verify File**. In the same session, **Saved backup verified** means
the contents authenticated and the encrypted bytes match the backup you made.
After reopening the app, **This backup opens** confirms the credentials work.

### Step 1: choose Text, and type the secret

Open [the app](https://404secnotfound.github.io/Keymaker-v2/) and switch from
**File** to **Text**. Type or paste what you want to protect.

The field blurs itself. That is not decoration — it is for the case where you
are doing this on a train, and it is why the walkthrough shot below shows a
smudge where the secret is.

### Step 2: decide how it will be protected

Open **Advanced**. Two choices matter, and both are written into the container
so that whoever opens it later does not have to remember what you picked.

![The Advanced panel, with Argon2id and the chained cipher selected](screenshots/walkthrough-1-protection.png)

- **Key derivation — Argon2id.** It is the default and it is the right default.
  PBKDF2 is faster and more compatible; Argon2id is *memory-hard*, which is what
  makes a GPU or an ASIC bad at guessing your password. The three sliders trade
  unlock time against cracking cost. **Calibrate for this device** measures your
  machine and picks the strongest settings that fit a time budget, which is
  better than guessing.
- **Cipher — AES → ChaCha (chained)** encrypts twice, under independently
  derived keys. Be clear-eyed about this: chaining two AEADs is defence in depth
  against one of them being broken, not a proven construction. Plain
  **AES-256-GCM** is the conservative choice and nobody should feel short-changed
  by it.

The **Effective configuration** line at the bottom is the whole decision in one
string. It is worth a glance, because it is what `inspect` will print back at
you years from now.

### Step 3: a password you will still have in a decade

![The password field, revealed, with the policy line beneath it](screenshots/walkthrough-2-password.png)

Note what the app says about the password, and what it refuses to say:

> Minimum policy met. This is a floor, not a strength rating — Keymaker cannot
> tell how you chose this password.

That distinction is deliberate. A meter that scores a password it did not
generate is guessing, and a confident wrong number about how safe you are is
worse than no number. If you want a figure the app can stand behind, use
**Random** or **Passphrase** — those it generated, so it knows the entropy
exactly.

**The failure mode here is not cracking, it is forgetting.** There is no reset,
no recovery email, nobody to call. Write the password down and put it somewhere
physical, or use a passphrase you will genuinely still produce in ten years.

### Step 4: encrypt

![The receipt — what was written, how it is protected, the ways in — above the Result field holding a keym2: container](screenshots/walkthrough-3-container.png)

What comes back starts with `keym2:` and is safe to paste anywhere text goes —
a note app, an email to yourself, a printed page. The **Download** button gives
you the same thing as a `.keym` file, which is what you want if it is going on a
USB stick.

Both forms hold identical bytes. Pick whichever survives your storage.

---

## Part 2 — Prove it opens, before you need it

This is the step people skip, and it is the one that decides whether any of the
rest mattered.

Go to **Decrypt**, paste the container back in, type the password, and turn on
**Verify only**.

![Verify only, reporting that the backup opens](screenshots/walkthrough-4-verified.png)

Verify-only decrypts, authenticates, and throws the plaintext away without
rendering it, downloading it, or putting it on the clipboard. You learn that the
backup opens without putting the secret back on your screen.

Check the reported size against the text you meant to protect.

> Check the size against the contents you expected. The right password on the
> wrong backup still verifies.

Do this **while the original still exists**. A backup you have never opened is a
hypothesis.

Back on **Encrypt**, the steps above the container preview now say what the page
knows about this backup:

![The six steps: content, access rule, review and create done, saved copy next, recovery test done](screenshots/walkthrough-5-steps.png)

**Recovery test** is done because the verify opened this exact backup: the
page compares the bytes, so a verify of some other container would not count.
**Saved copy** is still next, because nothing has been saved. A download
or a print only ever reads as started, since the browser does not say whether
the file was kept. It turns to done when you load the saved file on the Decrypt
tab and it verifies, or when you photograph every printed symbol on the
Recovery tab.

### What to keep, and where

| Keep | Why |
|---|---|
| The container (`.keym` file or `keym2:` text) | The encrypted data itself |
| The password | Separately from the container. Two places, or it is one lost envelope away from gone |
| A copy of [`keym2.py`](../reference/keym2.py) | So Part 3 works with no network. The app ships one at `/recovery/keym2.py` |
| A printed [RECOVERY.md](RECOVERY.md) | The procedure, when there is no working computer to read a repo on |
| One line, the SHA-256 of the release `SHA256SUMS` you verified | Written on that printed page. It lets you check a download years from now without trusting a signature that may by then be forgeable. See [the hash anchor](RECOVERY.md#check-a-download-against-a-hash-you-wrote-down) |

The key file, if you used one, counts as a second password: lose it and the
container is gone, exactly as if you had forgotten the passphrase.

---

## Part 3 — Open it again, years later, with no website

Assume the site is gone and you have two things: `vault.keym` and the password.

### What you need

Python 3.10 or newer, and two libraries:

```bash
pip install cryptography argon2-cffi
```

If you are offline, both ship wheels you can download in advance and install
with `pip install --no-index --find-links <folder> cryptography argon2-cffi`.
Storing those wheels beside your backup is a reasonable precaution.

### Step 5: ask the container what it is

`inspect` needs no password and cannot damage the file:

```bash
python3 keym2.py inspect --in vault.keym
```

It prints the format, the KDF and its parameters, the cipher, and whether a key
file is required — the same string the app showed you as *Effective
configuration*. This is how you find out what you are dealing with before typing
anything secret.

If it refuses, you are holding a **v1** container from an older Keymaker. Use
`keym.py` instead; [RECOVERY.md](RECOVERY.md) covers telling them apart.

### Step 6: decrypt

```bash
python3 keym2.py decrypt --in vault.keym --out recovered.txt
```

You will be prompted for the password. It is not passed as an argument on
purpose — a command line ends up in your shell history and in the process list.

If your backup is the `keym2:` **text** form rather than a file, add `--armor`:

```bash
python3 keym2.py decrypt --in vault.txt --armor --out recovered.txt
```

That is the whole recovery path. One Python file, two mainstream libraries, no
browser, no Node, no npm, no network — and nothing from this project that you
have to trust, beyond a file you can read in an afternoon.

### Step 7 — if your backup is on paper

If you printed the paper vault instead of keeping a file, scan every symbol.
Each one decodes to a line starting `KMPART2:` (`KMPART1:` on a sheet printed
before that envelope existed; `join` reads both). Put them all in one file, one
per line, and join them — order does not matter, each part says which it is:

```bash
python3 keym2.py join --in parts.txt --out vault.keym
```

You can go the other way too, to reprint a backup you still have:

```bash
python3 keym2.py split --in vault.keym --out parts.txt
```

Every part is needed. This is not a k-of-n share set — those are a different
thing, and `join` will tell you which parts are missing rather than handing you
a container that fails to open for reasons you cannot see.

### Step 8 — if your backup is a web page

If you saved a **self-extracting page**, you were left one `.html` file holding
the backup and a decryptor for it. Open it in any browser, type the password,
and it opens with no installation and no network. That is the whole point of it:
whoever finds the file does not have to find this page first.

It is an ordinary container underneath, so this script reads the file directly —
you do not have to pull the backup out of it by hand:

```bash
python3 keym2.py decrypt --in backup.html --out recovered-from-page.txt
```

Two things to know about that file. It uses **PBKDF2 rather than Argon2id**,
because browsers have had PBKDF2 built in for a decade while Argon2id needs a
WebAssembly module a page cannot count on carrying into 2040 — the trade is
"easier to open later" against "weaker if someone copies it today". And the
backup text is plainly visible inside the file, so even if the page's JavaScript
refuses to run, you can open it in a text editor, find the block beginning
`keym2:`, and use it like any other backup.

### If it does not work

The error will not tell you *which* input was wrong, and that is deliberate: an
error that distinguishes a bad password from a corrupt file is an oracle for
anyone who has stolen the container. [RECOVERY.md](RECOVERY.md) has the
troubleshooting list — the short version is check `inspect` first, check whether
a key file is `required`, and check for a stray newline if you pasted the text
form.

---

## What this walkthrough does not cover

- **[Recovery shares](FORMAT-V2-DESIGN.md).** You can split a container's key
  into *n* shares and require any *k* of them, so an heir with three envelopes
  can open it and any two of them cannot. That is the answer to "what if I am
  not around", and it is its own flow.
- **Key files**, which add a second factor that is a file rather than something
  you remember.
- **Passkeys.** A passkey slot is quick access, not a backup. The recovery
  procedure cannot use it, and how its secret is protected in transit and in
  vendor sync depends on the platform and has not been verified here. For a
  backup that has to last, use a roaming hardware key together with a passphrase
  or recovery shares. [RECOVERY.md](RECOVERY.md) has the detail.
- **Seed phrases**, which get their own handling: a Seed Phrase mode that checks
  each word as you type it, BIP-39 detection in the plain text box, and SeedQR
  export for getting one onto paper without a camera or a network.
- **Whether the app you used was the real one.** Nothing above establishes that;
  [VERIFYING.md](VERIFYING.md) and the in-app
  [verify page](https://404secnotfound.github.io/Keymaker-v2/verify.html) do.

---

## What keeps this page true

The problem with a written walkthrough is the same as with a video: the UI
moves, and the document does not notice. Two things run on every change so this
one does.

**The pictures are generated, not taken.**
`scripts/capture-screenshots.mjs` drives a real browser through the exact steps
above against the production build. Regenerating them is one command, which is
the only reason it actually happens. Writing this page found the script had been
broken since the reveal toggle gained an `aria-label` — nothing ran it, so
nothing said so.

**The commands are executed, not transcribed.**
`reference/recovery_test.py` reads this file, extracts every `bash` block, and
runs the commands in it against a container produced by the *shipping*
encryptor — then checks the recovered bytes match what went in. If a flag is
renamed or a prompt changes, this page fails the build rather than misleading
somebody at the worst possible moment.

That is the same standard [RECOVERY.md](RECOVERY.md) is held to, and it exists
because that test has already caught three ways that document had quietly
stopped being true.
