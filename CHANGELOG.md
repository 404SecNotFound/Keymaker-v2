# Changelog

## Keymaker v2.6.0

After **Saved backup verified**, choose **Make a spare copy**. Save the
encrypted file on another drive, then use **Check saved copy** to compare
its size and SHA-256 with the verified backup. For large files, use your
file manager to make the copy.

Selecting the original file also gives a match. Check where the spare is
stored and practice restoring it in a fresh session. The spare uses the
same password and recovery options as the original.

### Added
- A paper preview counts the QR codes needed for the finished backup.
  It shows when to keep the encrypted file separately and whether each
  recovery strip includes the backup.
- **Recovery → Test your printer** prints a sample QR code and a 50 mm
  scale line. Checking a photo of the sample leaves your recovery
  checklist unchanged. Check the real printout separately.

### Fixed
- When a full-page scan misses closely spaced QR codes, Keymaker tries
  each square in the row separately. Recovery still requires every part.

The backup format, cryptography and access rules are unchanged.

## Keymaker v2.5.1

With **Guide** on, the blue circuit stays visible as you move between
**Encrypt**, **Decrypt** and **Workspace**. The circuit rests on Workspace
and lights up as the app processes a file.

### Fixed
- Returning to Encrypt from Workspace or Tools keeps the selected file and
  the current step.
- Restoring a file and verifying the exact backup saved in this session
  now show distinct results. Only a matching saved copy earns the match seal.

The backup format, cryptography and access rules are unchanged. Existing
backups need no conversion.

## Keymaker v2.5.0

Create a file backup and verify the copy you saved.

Turn **Guide** on and choose **Encrypt → File**. Drop a file or browse for
one. The blue circuit follows encryption automatically. After the download
finishes, choose **Verify saved backup** and open that file from disk.
The shield appears only when the file authenticates and its SHA-256 matches
the encrypted backup created in this session.

**Verify only** checks the backup without exporting plaintext. To restore
the file, choose **Decrypt** and turn **Verify only** off. The backup format
is unchanged. Existing backups do not need conversion.

This release also adds streaming for large files in supported browsers,
startup self-tests, a checksum confirmation for seed phrases and clearer
recovery instructions.

### Added
- **A guided file backup and verification screen.** The circuit follows the
  writer through key derivation, key wrapping and payload encryption. You
  can pause the animation or use your device's reduced motion setting.
  A download that has started and a direct save that has finished have
  distinct messages. Neither earns the verification shield.
- **A receipt for the selected copy.** A different valid backup, a fresh
  session with no original fingerprint and a change to recovery options
  each have their own result. After an unsuccessful check, you can retry
  with the same file or choose another copy.
- **An interactive example.** Replay the stages and compare two copies of
  a public sample before and after a passphrase change. The example leaves
  your file untouched. The inspector limits its live preview to validated
  header fields.
- **Startup self-tests.** The page and its crypto worker check published
  test vectors before processing data. The page also checks that the
  worker belongs to the same build.
- **Checksum confirmation for seed phrases.** If the BIP-39 checksum
  fails, Encrypt waits for you to confirm the exact words. Editing them
  clears that confirmation.
- **A "Download for offline use" control in the top bar.** It opens a short
  dialog with links to the latest release on GitHub, to the steps that check it
  and to the README's steps for serving it locally. The release is a tarball
  that has to be checked and then served from a local web server, and the
  dialog says so; it does not open from a `file://` address. The links are
  plain links and the page makes no request of its own.
- **A guide across the app.** On a first visit, Encrypt and Decrypt show
  one step at a time. Recovery, Audio, Tools and the workspace show short
  instructions. Turn Guide off in the top bar to see the full form.
- **A generated password must be shown before it can seal a backup.** The
  field is masked and the password is cleared once the backup is sealed, so
  Encrypt is held until Show has been pressed, and so is Next on the guide's
  password step. Copy does not count, because the clipboard is wiped on a
  timer. A password generated after an earlier one was shown has to be shown
  too.
- **A focus ring on text fields.** Fields now show the same ring as buttons.
- **Files above 100 MB, where the browser can save to a file you choose.** In
  a desktop Chromium browser such as Chrome or Edge, Encrypt takes a file of
  up to 1 GB and writes the backup a chunk at a time to a file you choose in
  the save dialog. Decrypt opens a KEYM v2, v3 or v4 backup of up to 1 GB in
  two steps: the first checks the password and saves nothing, and "Save
  decrypted file…" then writes the contents to a file you choose. Nothing is
  saved until the file is complete, and recovery shares are shown only after
  the backup is saved. A stopped or failed save may leave an empty or partial
  temporary file where you chose to save. The container format is unchanged.
- **Verify only checks a backup of up to 1 GB** in any browser that can run
  the background worker, because it hands nothing back and needs no save
  dialog.

### Fixed
- **For anyone who generated a key file in v2.4.0**, keep the original
  data, backup and key file. In a fresh offline session, verify the saved
  copy using the intended password and key file. Then check whether the
  password alone also opens it. If it does, make a new backup with the
  saved key file selected and test a full recovery before replacing old
  copies. Updating Keymaker cannot change a backup already written.
- Editing a share count keeps the chosen threshold. Incomplete or
  inconsistent settings block encryption until corrected. If you edited the
  total on an earlier version, check the printed or recorded threshold.
  Create and test a fresh backup if the threshold differs from your intent.
  Old copies still follow the original rule.
- A passkey can verify a saved copy. Recovery stays untested until a
  password or share method succeeds. Printed instructions and rehearsals
  follow the requirements saved with the backup, including key files.
- A paste, drop or switch from Text that would lose words beyond the
  phrase grid is refused in full. Correct the input before sealing.
- Calibration asks before reducing Argon2id memory and shows both values.
- **The verified circuit fits on short phones** even when the fingerprint
  wraps onto a second line. WebKit can deliver the final progress signal
  after the worker finishes without changing the completed receipt.
- **Chromium session restore.** The result, recovery strip and rehearsal
  fields now turn off autocomplete so Chromium omits their contents from
  session restore.
- **Encrypt for a file above 100 MB no longer opens the save dialog before the
  background worker has answered, and the file limit now follows the worker.**
  The page asked once, at load, whether a worker could run, and kept that
  answer. If the worker's script then failed to load after Stop or a switch of
  input had already ended the first check, nothing told the page, so in a
  browser limited to 100 MB without a worker the file box said "1 GB max", a
  file above 100 MB was accepted, Encrypt File opened the save dialog, and the
  job was refused afterwards, so the file you chose got no backup. If you had
  chosen an existing file to overwrite, it may have been emptied. Encrypt now
  opens the dialog for a file above 100 MB only once the worker has answered a
  check. If it has not (the page has just thrown its worker away, which Stop, a
  switch of tab, of File and Text, Wipe now and the auto-lock all do, or the
  first check is still out), the press starts the check and waits up to one
  second for it, then goes on to the save dialog in the same press. If the
  worker has not answered within that second it opens nothing, reads nothing and
  says "Nothing was saved ... Press Encrypt File again in a moment"; your
  password and file stay where they are. That message is still what you see if
  no worker has answered within the second, so a worker that takes longer than
  that to start still costs a second press each time the page discards it. If the
  check fails inside the second, the press says the file is too large for this
  browser instead. A second press during the wait is ignored. If you wipe,
  the page locks, you switch tab, input or sidebar view, or you change a
  setting during the wait, nothing opens: the press says nothing after a wipe,
  lock or switch, and says the form changed after an edit, whatever the worker
  did. A page whose worker answered at load,
  the usual case, opens the dialog at once with no wait. The page now changes
  to "100 MB max" when the worker stops (an error in it, a browser that refuses
  to start one, or two checks that got no answer), whenever that happens. One
  check that merely times out, or is cancelled, no longer changes it. The
  container format and the bytes written are unchanged.
- **A numbered list reaches the seed phrase grid in its numbered order by every
  route, or is refused.** A phrase copied from a two-column list row by row
  reads "1. a 7. g 2. b 8. h", and a paste into a cell was already placed by
  its numbers or refused. Two other routes still threw the numbers away and
  filled the cells in clipboard order: pasting the list into the Text box and
  then pressing Seed phrase, and text that reaches a cell without a paste, such
  as a list dragged into it. For some phrases the wrong order passes the
  checksum, so the grid said "Checksum matches" about a phrase that was not the
  one on the page, and from the Text box the text was rewritten to it and that
  was sealed. Both routes now read the text the way a paste is read. A list
  that states its order goes in that order. One whose order cannot be told is
  refused with nothing placed. From the Text box, pressing Seed phrase (or the
  Seed phrase door) stays on Text, leaves the text as it was and says why under
  the box; nothing else moves, so a seal in progress and a backup on screen are
  left alone, no question about losing the backup is asked, and the door does
  not turn on recovery shares. In a cell the grid is left as it was and the
  status line gives the same reason.
  Text that is inserted into a cell is told from text that is typed: a drop, an
  autofill or a clipboard chip is read as a paste of the same text would be
  (numbers with no space after them such as "7.absent", words joined by commas,
  and text with no a to z letters included), and a numbered one or two words
  that would replace a different word are held to the rule a paste of them is
  (nothing is placed and the status line names the box). Typing, Backspace, a
  word followed by a space, and a spell-checker replacing one word are as they
  were. Words with no numbering go in the order they stand, as before; a comma
  with no space after it now separates two words, as it does in a paste, where
  it used to glue them into one. From the Text box, a short note
  with fewer than 12 words still goes into the grid cleaned and comes back
  as typed when the grid is left unedited. A notice about the text is taken
  down by whatever changes or empties it: a seal, a wipe, the lock, a change of
  tab, an edit, or a switch that is made.
- **"Check this printout" no longer calls the strips of a backup whose strips
  need the password too a different backup.** A backup made with "The strips
  need the password too" has recovery strips like any other, but the check
  looked for them only in backups whose strips open them alone, so every
  correct strip was reported as belonging to another backup, and the paper
  vault sheet printed no set code to match them by. The check now recognises
  those strips, matches them against the backup in full as before, and says
  that any of the threshold with the password open it. Strips of another
  backup are still reported as another backup's, and for a strip that matches
  no backup on screen, or none at all, the check no longer says whether the
  password is needed, since it cannot know: it says that any of the threshold
  open it, with the password if the backup was made that way. The container
  format is unchanged.
- **Switching to Seed phrase and back no longer changes what you typed.**
  Entering Seed phrase from Text cleans the text into the grid (letters only,
  lower case, 24 words at most) and used to leave the cleaned words in the
  Text box when you clicked Text again, so Encrypt sealed "vault pin safe
  combo upper" for "Vault PIN 4471, Safe combo 12-34-56 Upper". Text now
  comes back exactly as typed when you leave Seed phrase with the grid's words
  as they were entered, including after pressing a phrase length and pressing
  it back. A word you changed keeps the grid's words, and what Seed phrase mode
  seals is still what the grid shows. The kept text is wiped by Wipe now, the
  lock and a seal like the grid's cells.
- **Clicking the input choice that is already selected no longer erases
  anything.** Pressing Text while Text was highlighted, or File while File
  was, was handled as a switch. It emptied the output box and, on Encrypt,
  cleared the receipt and the backup just made, which after a Text seal is
  the only copy once the text and password have been cleared. On Decrypt it
  cleared the decrypted text. Pressed while a seal or an unlock was running,
  it also stopped that job. These presses now do nothing. Switching to a
  different choice behaves as before.
- **Setting up an inheritance no longer erases a backup you have just made.**
  Opened from the Tools tab (the Recovery page or the command bar) or from
  Decrypt's "Planning for someone to inherit this?" link, with the form
  already on Encrypt and Text, the plan still treated that as a switch to
  Text. It emptied the output box and dropped the receipt, which after a Text
  or Seed phrase seal is the only copy of the backup, and from the Tools tab
  it also stopped a seal that was still running. It now changes the input only
  when the form is not landing on Text.
- **Switching the input after a Text or Seed phrase seal now asks first.**
  Once the text and password are cleared, the backup in the output box is the
  only copy. Pressing a different input choice, or the Back up a seed phrase or
  Encrypt a file start, used to empty it with no warning. If that backup has not
  had a download, a print or a save started from it, a question now says what
  would be lost and that it may be the only copy. It opens on Keep the backup,
  and Escape, a click outside and Close all keep it, with everything as it
  was. Switch and lose it does what the switch did before. A .keym download, a
  print of the paper vault or a save counts, since the page cannot see more
  than that it was started. Copying, the QR picture and the self-extracting
  page do not count, so the question is still asked, and it says so: it reads
  "This backup has not been downloaded as a .keym file or printed from this
  page", not that nothing was downloaded. With no backup on screen, or one that
  was downloaded as a .keym file or printed as a paper vault, a switch is
  instant, as it is on Decrypt and while a seal is running.
- **A click on a seed phrase cell no longer picks a suggestion.** The list of
  suggested words was drawn over the cells below the one being typed in, so a
  click or tap meant for one of them chose a suggestion instead. The word you
  had typed was replaced by another word on the list, and the cell you aimed at
  was not selected. The list now sits under the grid, in a row of its own that
  is always there and scrolls sideways, so it covers no cell and opening or
  closing it moves nothing on the page. A word that is already complete, such
  as "cat", is offered no list.
- **An update accepted in one tab no longer reloads a tab holding unsaved
  work.** A tab showing one-time recovery shares, a backup not yet saved, or
  a running job stays as it is, says Keymaker was updated in another tab, and
  reloads when its banner is pressed.
- **A numbered list pasted into the seed grid goes where its numbers say.**
  A list copied row by row from two columns used to fill the cells in the wrong
  order, and a scrambled phrase can still pass the checksum. A paste whose
  words all carry numbers in one run is placed by those numbers, whatever order
  it came in and whichever cell it was pasted into. A paste whose order cannot
  be told (a number missing, repeated or out of range, a label that changes from
  word to word, a mark or letter other than a to z inside a word) places nothing
  and says why in the status line, beside the usual verdict. A numbered paste
  writes only the cells its numbers name and leaves the others as they are, so
  the two halves of a backup card can be pasted one after the other, and a run
  past the end of the grid, such as 13 to 24, makes it longer. One exception,
  for a numbered paste of one or two words, such as a single word copied with
  its number to fix a cell: it fills an empty cell, and may repeat the word a
  cell already holds, but if it would replace a different word nothing is
  placed (not even the other word of a pair), and the status line names the
  box and says to clear it first or type the word in it. Three or more numbered
  words still replace what their own cells hold. The status line says "N of M
  words entered" until every cell is filled, and the checksum is judged only
  then.
- **A paste of words the seed grid cannot read now says so.** Words written in
  bold or fullwidth letters, or in another script, and separated by spaces,
  were dropped without a word. The status line now says nothing was placed,
  that none of the pasted text is made of the letters a to z, and asks for the
  words again in plain letters. What the grid accepts is unchanged.
- **A device that cannot supply the memory a backup needs no longer says the
  password is wrong.** A backup may ask for up to 256 MiB to check a password.
  On a phone or in a tab that cannot allocate that much, Keymaker used to give
  the same answer as for a wrong password. It now says the device could not
  provide the memory and that what you entered could not be fully checked
  there, and a backup with another way in still opens through it. Making a
  backup with a setting the device cannot run says that nothing was made and to
  lower the memory setting (the Audio tab, which has none, says to try another
  device). `keym2.py` and `keym.py` say the same, asking for a lower memory or
  parallelism setting, and exit with status 3, also when the failure is that
  threads could not be started.
- **`keym2.py` and `keym.py` no longer overwrite a file they are reading, and
  an interrupted write no longer damages the output.** Refused before anything
  is read, written or printed: an `--out` that is the same file as `--in`,
  `--key-file`, `--shares-from` or a standard input redirected from a file that
  the command reads (the same path, a relative or absolute spelling, a symlink
  or a hard link); a standard output or standard error redirected to one of
  those same files (`>>`, `<>`, `>`); and an `--out` that is the same file as a
  standard output or standard error redirected to a file. So `decrypt --in X
  --out X`, `decrypt --in X >> X`, `--out X 2>> X` and `cmd < X > X` are
  refused, and before this `decrypt --in X --out X` replaced the container with
  its plaintext and exited 0. For `>` the shell had already emptied the file,
  so the refusal can only stop the command writing more. Not refused: a
  standard input redirected from a file is compared only with `--out`, standard
  output and standard error, so `--key-file K --out Y < K` runs, since nothing
  is written to K. **A pipe from the same file
  is not detected** (`cat X | keym2.py decrypt --out X`): the script is given no
  file name to compare. When standard error is itself one of the files being
  protected, the refusal is not written into it: it is printed on standard
  output instead, and if that is protected too nothing is printed and the exit
  status 1 is all there is.
  The output is now written to a private temporary file beside `--out`
  (`.keym-<random>.tmp`, mode 0600, a short name that does not repeat the
  target's) and renamed into place, so an existing file at `--out` is never
  left half-written. A full disk, an error or a single Ctrl-C leaves it as it
  was and removes the temporary file. If the run is killed (SIGTERM, SIGHUP,
  SIGKILL, power loss) or is interrupted twice, a file named
  `.keym-<random>.tmp`, mode 0600, may remain beside the output and may hold
  plaintext; delete it. The existing `--out` is unchanged in those cases too.
  The scripts install no signal handlers: SIGTERM and SIGHUP end the command
  at once, as before, and Ctrl-C ends it as before. If a temporary file that
  was created cannot be removed, a warning names it.
  Behaviour that changes with this: the directory of `--out` must be writable
  and searchable even when the file is, and need not be readable; a nearly full
  disk needs room for the old file and the new one together; the result is a new
  file, so other hard links to the old one keep the old bytes and its group,
  ACLs and extended attributes are the defaults for a new file; a file that
  cannot be renamed over (a single file that is bind-mounted) is refused with
  its reason, never written in place. A device such as `/dev/null` is no longer
  given mode 0600 when the script is run as root, and a write error in
  `keym.py` prints `error:` instead of a traceback.
  Some messages for an `--out` that cannot be written say more than the
  `cannot write <path>: <reason>` both scripts printed before. A new file in a
  directory that is not writable, or on a read-only filesystem, says that the
  directory is not writable, that the new file could not be created and that
  nothing was written. An existing file in a directory that is not writable,
  which used to be written in place, is now refused with a message saying the
  output goes through a temporary file there, so the directory must be writable
  even when the file is. A file that cannot be opened for writing names the
  write permission it needs on the file and the search permission it needs on
  the directory.

### Changed
- **New backups using Argon2id require at least 19 MiB and two passes.**
  Older backups with lower settings can still be opened.
- **Release verification.** The release workflow checks that the tagged
  commit is on `main`, compares independently built manifests and checks the
  packaged files before publication. The recovery and verification recipes
  use the same directory for checking and serving a downloaded build.
- **The file box says which limit applies in this browser.** It reads "1 GB
  max, saved where you choose" where the browser can stream, and "100 MB max
  in this browser" where it cannot. Firefox and Safari have no save dialog and
  stay at 100 MB to encrypt and to open. KEYM v1 and IttyBitz files are one
  block by format and stay at 100 MB everywhere. A refusal for size now says
  which of these applies and where a larger file can be handled.
- **The recovery guidance gives measured figures.** `reference/keym2.py` has
  no size limit of its own but reads the whole backup into memory. On one
  machine (4 cores, 15 GB of RAM) a 1 GiB backup needed about 4.1 GiB, which
  is why the app stops at 1 GB. RECOVERY.md, the README, the in-app guide and
  the format design's section 5 introduction say so.
- **The app now stores one word in the browser.** Whether the guide is on is
  kept in `localStorage` under `keymaker.guided`, as "on" or "off". Nothing
  else is stored. Where storage is unavailable the guide is on each visit.

## Keymaker v2.4.0

No format change. v2.4.0 writes exactly what v2.3.0 wrote, every container
reads as before, and three fixtures are appended that pin how a new backup's
ways in are written.

The creation workflow (roadmap 9.6). The Encrypt tab shows the steps of
making a backup and what the page knows about each one. A Format detail
switch keeps header bytes, offsets and KDF parameters off screen until they
are asked for. Testing a backup, changing tabs and the auto-lock no longer
destroy an unsaved backup. The assurance work (roadmap 9.1 to 9.4)
narrows several claims to what the app establishes, makes the inheritance
plan honour "The strips need the password too", stops the worker
sending the plaintext back for verify-only and the rehearsal, gives each
secret buffer one owner that erases it, and writes a new backup's ways in
with one derivation.

### Added
- **A "Format detail" switch.** Header bytes, offsets and KDF parameters are
  now off by default, in the container pane, the receipt, the Recovery tab
  and the Decrypt tab's format line, and the self-extract notice keeps its
  trade-off without the per-format reasons. The switch in the container pane
  shows them. KDF and cipher names, the format version, the byte map and
  every warning stay on screen either way. The switch is not stored.
- **The steps of making a backup are shown on the Encrypt tab.** Content,
  access rule, review, create, check saved copy and prepare recovery, each
  marked with what the page actually knows. It is status, not a wizard, and
  nothing is gated by it. A download or print is shown as started, never done,
  because the browser does not say whether anything was kept. The saved copy
  is marked done only when every printed container symbol has been
  photographed on the Recovery tab and matched to this backup, and recovery
  only when a rehearsal from the shares has opened it.

### Fixed
- **The Recovery tab set whole sentences in monospace.** The saved-copy and
  recovery-test lines are now in the body face; short data keeps monospace.
- **The stale-verify notice said "credentials".** It now says "password or
  recovery shares".
- **The saved-copy step did not say how to check the copy.** It now names both
  ways: load the saved file on the Decrypt tab and verify it, or photograph
  every printed symbol on the Recovery tab.
- **The step list's rows did not line up.** Two labels wrapped and pushed their
  state words out of line. They are now "Saved copy" and "Recovery test", and
  each step keeps its state on the row's bottom line whatever its label does.
- **The Format detail label wrapped.** It is now two words, with what it shows
  in a tooltip beside it and in the switch's accessible description.
- **The container pane promised header bytes it did not show.** With Format
  detail off, its first-visit copy still said it would itemise the container
  "header byte by header byte". It now names what it shows at the current
  detail level, and so does its button.
- **The Recovery tab reported a change nobody made.** After testing a backup on
  the Decrypt tab, it said the Encrypt form's content had changed, because the
  two tabs share their input. Content and input type are now compared only on
  the Encrypt tab.
- **The auto-lock destroyed an unsaved Text-mode backup.** With no recovery
  shares on screen, the lock cleared the container in the output box, which
  is the page's only copy until it is saved, along with its receipt and
  steps. The lock now keeps them and still clears the password, plaintext,
  key file and any decrypted output. The timer no longer re-arms for the
  container alone. A File-mode backup, already downloaded, is cleared as
  before.
- **The auto-lock forgot the backup its spared shares open.** With recovery
  shares on screen, the lock kept the shares but cleared the receipt, the
  steps and a passed rehearsal. It now keeps what is known about that backup
  and still clears the secrets. With no shares on screen it behaves as before.
- **Testing a backup from the Recovery tab destroyed it.** The test switched to
  the Decrypt tab, and the switch cleared the receipt, the steps and, in Text
  mode, the page's only copy of the container. The created backup now
  survives a tab change; a wipe or the auto-lock still clears it. A verify
  that opens this exact backup, matched by its SHA-256, now counts as a
  recovery test, and as a checked saved copy when the file was loaded from
  disk.
- **A verify result stayed on screen after its input changed.** Loading
  another backup, choosing another key file, switching the unlock method or
  typing a new password left "The backup opens with this password" beside an
  input it had never checked. The result now gives way to a notice naming
  what changed, and returns if the checked input is put back.
- **The receipt described backups that were no longer on screen.** Starting
  a new encryption left the previous receipt up, with buttons that did
  nothing, through the run, a Stop and a failure. Changing the settings after
  a seal left the receipt reading as a description of the form. The receipt
  now comes down when a new job starts, and says what has changed since its
  backup was made. The Recovery tab records when a download or print was
  started, and says that the page cannot see whether it was kept. The paper
  vault and download no longer act after a wipe or lock that happened while
  they were loading, and the exact rule for opening the backup is shown above
  the Encrypt button before anything is written.
- **Several claims said more than the app establishes.** The verify page and
  `docs/VERIFYING.md` now say that a matching hash shows which files were
  downloaded, not which bytes the browser ran, and that a signature's identity
  has to be checked from outside the page. The sealed-status panel names how
  many cached files it did not check, and says a match shows the files are
  consistent, not who made them. Clearing the page is described as clearing it,
  not as erasing memory. The inspector's slot-table line says a change made
  without a key is reported, and the "zero knowledge" keyword is gone. The
  README and `HOW-IT-WORKS.md` no longer imply the review on record covers the
  current format, and `docs/AUDIT-BRIEF.md` scopes the review it does not yet
  cover.
- **The inheritance plan contradicted "The strips need the password too".**
  With that option on, the plan still told the owner that any k shares open
  the backup on their own, when the backup it was about to write opens only
  with the password and the shares together. The inspector's plan pane drew
  the same backup as two ways in (three with the passkey switch still on) where
  the worker writes one, and the "Recovery shares" explanation said the shares
  open it without the password. All three now read one access policy, the same
  one the worker request is built from, and `npm run test:access-policy` holds
  that policy against the shipping worker: every way in it describes opens a
  real container, and every credential set it does not describe is refused.
  Turning recovery shares off also no longer leaves the plan describing a
  share set that will not be issued.
- **Verify-only and the rehearsal brought the plaintext into the page.** Both
  asked the worker for an ordinary decrypt and zeroed the result on arrival, so
  nothing was shown but a full copy of the secret still crossed into the page's
  memory. They now ask for a verify, which answers with the byte count and what
  the reader established, and never the contents. With no worker the check runs
  in the page and the result says so. The verify result also names the kind of
  slot that opened the backup, so strips typed with a password are reported as
  the password and the strips together. `npm run test:verify-transport` checks
  every message the worker sends back, for every format it reads.
- **Shamir coefficients and several other key buffers were not erased.** The
  random coefficients a share split draws, the packed share record, the share
  values after enrolment, and on some failure paths the master key and the
  share secret, stayed in memory after the operation that made them. Each now
  has one owner that erases it in a `finally`, on success and on failure.
  Coefficients supplied by the conformance harness are left untouched, so every
  test vector still compares byte for byte. Enrolling a share set with an
  invalid threshold is now refused before the password is derived.

### Changed
- **Creating a backup with a share set or a passkey derives the password once.**
  The passphrase slot used to be written first and each extra way in enrolled
  afterwards, and each enrolment derived the password again to reopen the
  backup, so a backup with every way in cost three derivations. They are now
  written in one operation. The backup is byte for byte what the old path wrote
  given the same random inputs, and both the TypeScript and the Python
  reference check that. Three test vectors with a password, a share set and a
  passkey are added to the corpus.

## Keymaker v2.3.0

One additive format change: a new slot type, `0x03` (FORMAT-V2-DESIGN §4.8),
which a container carries only when its owner chooses it. Every container
v2.2.0 wrote reads exactly as before, the existing fixture corpus is unchanged
(three vectors are added), and both parity gates pass.

One format revision, opt-in: **KEYM v4** (`docs/FORMAT-V4-DESIGN.md`), a delta
on v3 whose only change is a padded payload. Nothing the app writes by
default changes, and every v2 and v3 container reads exactly as before.

### Added
- **KEYM v4: the container's length no longer states the plaintext's.** v2 §8
  and v3 §7 both deferred this. The payload now seals a stream of an 8-byte
  length prefix, the plaintext and zeros, padded to a bucket: 256 bytes for
  anything up to 248, and Padmé above that, so a 12-word seed, a 24-word seed
  and a password give the same file. Header, slots, MAC and chunking are
  v3's; the version byte sits inside every AAD, so a relabelled container
  opens in neither direction. Specified first, implemented in `keym2.py` from
  the spec (`encrypt --pad`, and `inspect` says "padded bytes" rather than
  claiming a plaintext length), then TypeScript; byte-identical across both,
  three ciphers, both KDFs and every stream boundary; a published vector held
  in both; seven frozen fixtures; RECOVERY.md's commands claim v4 and
  `recovery_test.py` executes them against v4 containers the app wrote. v4
  is written on request only, so the paper vault does not grow by default;
  the self-extracting page keeps its v3 container and its writer refuses v4.
- **"Hide the size of what is inside"**, under Advanced on the Encrypt tab, is
  how the app writes v4. Off by default, with the cost stated beside it: up
  to 248 bytes plus under 7%, more symbols on paper, and older readers
  cannot open it. A browser test shows a one-byte and a 200-byte secret
  sealing to the same length.
- **Re-seal an old backup.** With a v2, v1 or IttyBitz backup open, the
  Decrypt tab says its list of ways in is not authenticated and offers to
  re-seal it. The button carries the recovered text to the Encrypt tab (a
  recovered file, already downloaded, is asked for), and the ordinary seal
  writes today's format with a password the owner types. Shares and
  passkeys are not carried over, and the notice says so. Not a one-click
  re-encrypt on purpose: the password is cleared on success and the
  plaintext erased, and a silent re-seal would have to keep both.
- **Releases carry a GitHub build attestation** on the tarball and on
  `SHA256SUMS`, beside the Sigstore signature and not in place of it, so
  `gh attestation verify` checks the same bytes with nothing but GitHub's CLI.
  VERIFYING.md says what it asserts and why `--signer-workflow` is not
  optional.
- **Recovery strips scan back in.** The paper vault has always printed a QR on
  every recovery strip, and nothing in the app could read one into the shares
  box. The shares box now has *Scan share QR images*, and a scan on the Decrypt
  tab sorts what it reads: shares to the shares box, container parts to the
  container box, so a whole printed backup can be photographed and dropped in
  at once. A strip scanned twice is entered once.
- **RECOVERY.md explains recovering with shares**, with the `keym2.py
  --shares-from` command, and `recovery_test.py` runs it against a share set
  issued by the shipping enrolment.
- **Strips that need the password too.** A new slot type, `0x03` (FORMAT-V2-DESIGN
  §4.8), takes the password *and* k strips together: the executor holds one,
  the family the other, and neither opens the backup alone. The switch sits
  under Recovery shares, off by default, and states the cost where the choice
  is made: a forgotten password or too few strips loses the backup, and older
  readers cannot open it. No passkey can be added beside it. The shares
  dialog, its rehearsal, the paper vault and the receipt all say which kind
  of strip it is; the Decrypt tab tells someone with strips and no password
  that the password is needed too, instead of "decryption failed", and so
  does `keym2.py`, which then asks for it. Specified first, implemented in
  `keym2.py` from the spec, then TypeScript; byte-identical across both
  versions, three ciphers and both KDFs; three frozen fixtures; RECOVERY.md
  explains it and `recovery_test.py` runs it.
- **Strips that carry the backup, for a small one.** When a backup fits one
  printed symbol, the shares dialog offers *Put the whole backup on every
  strip*. Each strip then prints the backup beside its share, so any k strips
  open it with no sheet and no file. The dialog says the cost in the same
  place: k holders who get together need nothing else. Off by default, and
  chosen again for every share set. RECOVERY.md explains the second code, and
  its `join` command is executed by `recovery_test.py`.
- **Scan with the camera.** On the Decrypt tab, *Use the camera* and *Scan
  strips with the camera* open the device camera and read strips and
  container symbols held up one after another. It says what is in and what is
  still needed ("1 of the 2 needed. Show the next strip."), leaves out a strip
  from a different set, stops by itself once there is enough, and hands the
  codes to the same boxes a scanned photo fills. The camera is released when
  the dialog closes. Frames never leave the page.
- **Several QR codes from one photo.** A photo of a whole sheet, strips and
  container symbols together, is read in one go, on the Decrypt tab and in the
  printout check. The browser's own `BarcodeDetector` is used where it exists;
  otherwise jsqr reads a code, paints it out and looks again, then searches
  overlapping tiles, since with several symbols in view it can pair finder
  patterns from different ones and read none. A photo of a single code costs
  what it did before.
- **Check a printout.** The Recovery page takes photos of a printed strip or
  container symbol and says, for each code, whether it read back intact and
  whether it belongs to the backup created in this session. Nothing is joined
  or decrypted and no password is asked for. A strip is matched on its full
  set id against the container's share slots, which works even for a backup
  written straight to a file; a container symbol on its fingerprint and
  length, which needs the backup on screen. A new seal or a wipe clears the
  results.
- **A set code on the paper vault.** FORMAT-V2-DESIGN §4.6 names the first two
  groups of a `KMSHARE2` strip, which every strip of a set already shares, the
  *set code*. The owner's sheet prints it, taken from the container, so it is
  there even on a sheet printed later without strips; each strip prints it in
  its heading; `keym2.py inspect` prints it for a share slot; and RECOVERY.md
  says how to use it to sort strips by backup. Both implementations compute it
  and the parity gate compares the strings. It is a label for people and
  opens nothing.
- **Share-set presets.** *2 of 3* and *3 of 5* buttons sit above the share
  fields and fill both at once. The fields stay; a preset shows as chosen only
  while both still match it.
- **RECOVERY.md is executed, not just tested beside.** `recovery_test.py` now
  runs every command in the page's `bash` blocks against containers the app
  wrote, for v1, v2 and v3, with and without a key file, and with shares. Each
  `inspect` and `decrypt` line names the versions it is for, and that claim is
  checked: the right script opens the file and the wrong one refuses it. A
  command the runner does not recognise fails the suite. Step 3's two sample
  outputs are compared line by line with what `inspect` prints.

### Changed
- **Paper vault symbols are larger-moduled.** A printed container symbol is
  now at most a version-25 QR (FORMAT-V2-DESIGN §7.3 "Symbol size"), 0.38 mm a
  module at the sheet's 46 mm, where a full version-40 symbol was 0.254 mm.
  Each symbol carries 702 container bytes instead of 1,704, so a backup takes
  more of them. Readers are unaffected: any part size reassembles.
- **`keym2.py split` writes KMPART2 by default**, as §7.3 already required of a
  writer, at the same size the app prints. `--v1` writes KMPART1.

### Fixed
- **The shares dialog said k holders "need nothing else from you"**; they also
  need a copy of the backup. It says so now.
- **The same container symbol scanned twice was refused** as "supplied twice".
  Scanned container codes are now de-duplicated, as strips already were.
- **`keym2.py split --v2` wrote parts no level-M QR can hold.** Its default of
  1,734 bytes per part was the KMPART1 figure for a version-40 symbol; with
  KMPART2's fingerprint, length and checksum each line was 2,359 characters,
  over the 2,331 a version-40 level-M symbol holds.
- **The paper vault printed its container symbols as a low-resolution bitmap.**
  A full part is a version-40 symbol, and it was drawn into a 300px canvas: at
  a devicePixelRatio of 1 that is 1.66 pixels per module, which the printer
  could only stretch. No scale of it decodes. The sheet now draws every symbol
  as SVG, which the printer renders at its own resolution, and a new test scans
  every symbol of a multi-part sheet back into the container.
- **The Recovery kit offered only `keym.py`, which reads KEYM v1 only.** It now
  offers `keym2.py` first, plus `requirements.txt`, and labels `keym.py` as
  v1-only. `requirements.txt` is precached with the rest of the kit.
- **Escape or a click outside the one-time shares dialog discarded the
  shares.** It now closes only from its X or *I have saved these shares*, and
  it scrolls: with five or more shares its lower half was off-screen.
- **The idle lock kept the shares but wiped the container they open** (Text
  mode, where the container exists only on screen).
- **Choosing recovery shares after a passkey left the passkey in charge**, so
  an heir with enough shares was asked for a tap and told there was no passkey.
- **Returning from Tools wiped the Encrypt or Decrypt form.**
- **The QR scanner could not read the paper vault's own container symbol** off
  its canvas; it now retries at several scales before reporting a miss.
- **The encrypt-side inspector never showed the passkey slot** it was about to
  write.
- **Audio: a hidden payload revealed through Web Audio lost its low bits** on
  every sample above 16384 and was reported as a wrong password. A WAV is also
  recognised by its bytes now, not only its name.
- **Service worker: a deploy inside the HTTP cache window could freeze the
  previous `index.html` into the new cache**, which the sealed status then
  reported as tampering. The shell is fetched with `cache: 'reload'`.
- **`keym2.py` reported "decryption failed" for a text backup with a blank
  first line or a leading space.** §7 says readers strip ASCII whitespace.
- **`keym.py` crashed with a traceback on an 8 to 14 byte file.**
- Documentation: README's `--outfile` (the flag is `--out`); SECURITY.md's
  length-leak wording (it is exact) and format scope (the app writes v3); the
  in-app dice note (100 d6 rolls clear 256 bits, not 99).
- **A backup saved as text and chosen as a file on Decrypt** (a .txt of armor,
  a saved self-extracting page, paper parts, a shares file) was read as a
  legacy blob and reported as a wrong password. It is now read as what it is.
- **The idle lock no longer fires in the middle of an operation**, and a Stop
  pressed while a large file is still being read now stops it. With Passkey
  quick access on, that Stop never asks the authenticator or mints a passkey,
  and a test now covers it.
- **A QR scan that finishes after a tab switch or a wipe is dropped** instead
  of landing in whatever form is showing.
- **Notices say what happened:** no "nothing was pasted" beside a paste that
  was kept; no "type the password" after a scan that was not a complete
  backup; the Recovery page reports whether the container was saved and
  whether it was rehearsed. A rehearsal no longer carries over to the next
  backup sealed in the same session.
- **The Decrypt password is no longer graded against the encrypt policy**, and
  names containing `..` are accepted.
- **Accessibility:** accessible names for the output toolbar and every toast's
  close button; the lock warning and clipboard countdown are announced at
  milestones instead of every second; axe now scans the result states.
- **The inheritance plan opens where its steps can be followed** (Text mode,
  so the paper vault is available).
- **Offline:** `/verify.html` is precached, and the service worker only reads
  its own cache on the shared Pages origin.
- **The two implementations agree on which characters a reader ignores**
  (FORMAT-V2-DESIGN §7): a Notepad-saved backup with a byte order mark opened in
  the app and failed in `keym2.py`. Both also compare a `KMSHARE2` set id in
  full, compare a part checksum as text, and confirm a master key against the
  payload before using it, which stops share enrolment on a v2 container with
  a spliced-in slot from wrapping the shares around the wrong key.
- **Secret hygiene in the crypto core:** fewer unerased copies of passwords,
  key files, share values and plaintext; a legal worst-case container is no
  longer refused as too large; a Shamir module that fails to load is reported
  as such, not as a wrong password.
- **RECOVERY.md had drifted from v3.** Step 3's v3 sample was missing the
  `container` and `table mac` lines the tool prints; the primitives table
  described only v2's 8-byte core header; and it, and the README, said the
  conformance suite opens the fixtures "under whatever version is installed"
  of the two libraries, when CI installs exact pinned versions only. The Step
  2 and Step 4 comments now say `v3 or v2`.
- **The self-extracting page kept what it had recovered.** A later failed
  attempt left the plaintext in the hidden text box, a binary result left the
  previous text there, and the save link's blob URL was never revoked. Each
  attempt now clears all three first. The password box no longer asks the
  browser to save the backup's password. Pages written earlier carry their own
  copy of the decryptor and are unchanged.
- **The self-extract refusal gave the wrong reason.** A chained backup was
  described as ChaCha20-Poly1305, and a backup opened only by shares or a
  passkey was told its password slot used Argon2id. It now says chained, and
  that the backup has no password slot.
- **Audio Hide refused 24-bit, 32-bit, float and `WAVE_FORMAT_EXTENSIBLE`
  WAVs** as "Only 16-bit PCM WAV is supported", while FORMAT-AUDIO-STEGO.md
  promised any WAV. They are now read directly at their own sample rate and
  scaled to 16 bits, never through Web Audio, which resamples. A stego WAV
  re-saved losslessly at a greater depth still reveals. ADPCM, A-law and µ-law
  WAVs are still refused, and the document says so.
- **The sealed panel claimed more than the policy enforces.** "Forbidden to
  talk to any server, for every request to anywhere" is not something a page
  CSP can do. The panel now says what is blocked and names what is not
  covered (sending the tab to another address, WebRTC, requests for the site's
  own files, workers), and a test fails if it goes back to the total claim.
- **A module that failed to load could still read as a wrong password.** The
  KEYM v2 module itself, and the Shamir code used when adding shares, were
  imported without the typed "could not be loaded" error the other lazily
  loaded modules use. Every other lazy import of either module (the page, the
  no-worker fallback and the worker) now goes through the same two loaders,
  and a test fails if a bare one comes back.
- **Decoded share records were not erased.** The record a share decodes to,
  the checksum input built from it, a record refused for its padding bits, and
  the value dropped by two callers that needed only a share's set id or index
  (the password-and-shares check and the printout check) are now zeroed.
- **`keym2.py` comments said v2 is what it writes** (v3 is the default) and
  named `--outfile` (the flag is `--out`). The comment calling the slot walk's
  error guard "defence in depth" was wrong. §6's range admits
  `memory_kib=1` with `parallelism=8`, and that guard is what keeps such a slot
  from blocking a valid one. The self-test now builds that container.
- **Build and release:** a checkout path with spaces builds; deploy and release
  refuse to sign bytes the independent builds did not reproduce; the reference
  self-tests run on Python 3.10, now from a hash-pinned closure resolved for
  3.10 as well as 3.12 (it adds typing-extensions) rather than with `--no-deps`.
  `pin-conformance-deps.py` also stopped resolving for `manylinux_2_17` alone,
  which cannot see the argon2-cffi-bindings wheels CI installs and would have
  downgraded them on the next regenerate.

## Keymaker v2.2.0

A design release. Nothing about the container format, the ciphers or the key
derivation changed — v2.2.0 reads and writes exactly what v2.1.0 did, and the
fixture corpus in CI is what says so. What changed is what the app looks like,
and how much of that is now checked by a machine rather than by eye.

### Added
- **The container inspector summarises before it itemises.** Encrypting with an
  empty form, the right-hand pane no longer paints a header hex row, a slot
  table and three green ticks describing a file nobody has made yet. It states
  the cipher and how many ways in, with the itemisation behind a button that
  says what it will show. Real input opens the detail on its own, and closes it
  again if the input goes away.
- **Three design gates in CI, each sabotaged and shown to fail.**
  `test:icons` holds every rendered lucide icon to a size the design system
  names; `hero-plate.spec.ts` reads composited pixels and holds the hero plate
  to being both visible and safe to read over; and `apply-build-id.mjs` now
  fails the build when the service worker precaches a file the export does not
  contain. All three read what the browser painted rather than what the source
  says, because each of the defects they catch was invisible in the source.

### Changed
- **The display face is Plus Jakarta Sans** (OFL-1.1, vendored, precached).
  The stacks previously led with Satoshi, which was never vendored and so was
  never actually drawn — the ITF Free Font License forbids distributing the
  binary through a public repository.
- **Disabled controls are drawn rather than dimmed.** A disabled button loses
  its fill and takes a `line` border with a `muted` label, instead of the whole
  element being held at 50% opacity. On the filled primary the old treatment
  composited to a mid-grey pill that read as an ordinary, available button.
- **The Advanced panel asks two questions instead of presenting one wall** —
  key derivation on one side, what the container carries on the other.
- **A cipher-field plate sits behind the hero**, replacing the deep-field one,
  and is actually visible: it had been held under three suppressors at once and
  was lifting the canvas by about two values out of 255.
- **Icons are rationed to three sizes**, each with a job: 14px inline, 16px
  standalone and in controls, 20px display. Six were in use, expressed three
  different ways.

### Fixed
- **The freeze warning now precedes the freeze**, and its test establishes its
  own premise instead of assuming it. The test had been red on `main` in
  firefox through three merges, reporting the app as failing to warn when the
  app was right not to.
- **Release notes read the container version out of the source** instead of
  restating it, so they cannot drift from what the app writes. The published
  v2.1.0 notes said "KEYM v2" while the app wrote v3, and the test that should
  have caught it asserted the same literal the generator hard-coded.

## Keymaker v2.1.0

Everything below shipped between v1.0.0 and v2.1.0. There is no separate
v2.0.0 section: that tag was cut mid-stream, while this file still said
"Unreleased", and splitting the entries after the fact would be a guess about
which side of a lightweight ref each one fell on. The commit range is the
authority for that; this is the record of what changed.

### Added
- **A container inspector beside the form.** The desktop layout is now a
  two-pane workbench: the form on the left, and on the right a pane that
  reads the container's header out loud — the magic bytes, the format
  generation, and every slot in the table with its KDF and cost. It parses
  with the same functions the unlock path trusts, live as a container is
  loaded on the Decrypt side and from a header peek captured at seal time on
  the Encrypt side; before anything exists it restates the form's plan,
  labelled as a plan. A v2 container is called out as having an
  unauthenticated slot table; the browser suite holds the pane's slot count
  to the container's own slot-count byte, and a corrupted version byte must
  produce no rows at all.

### Changed
- **The visual identity moved from amber glass to "Nightpaper"** — one warm
  taupe family printed on near-black: `#0E0D0B` ground, `#171512` cards,
  `#1D1A17` fields, and elevation carried by a 1px hairline plus fill
  difference rather than blur or shadow. There are no drop shadows anywhere,
  and inside a card exactly two levels: a resting container has no fill and is
  drawn by its hairline, a field or a selected option carries the inset tone.
  Type is Plus Jakarta Sans for text and JetBrains Mono on every data surface —
  hex bytes, armor, share strings, KDF parameters — both OFL, self-hosted,
  lockfile-pinned and precached for offline. (v2.1.0 itself shipped with
  Satoshi at the head of the text stack and no binary behind it, so its display
  weight fell through to the system UI face; the licence forbids vendoring it
  and the replacement landed after that tag.) The hero carries a generated bokeh plate at 40%
  behind a canvas scrim, dissolving to flat canvas before any form.

  **The accent colour is gone rather than restyled.** The primary action is
  the highest-contrast neutral — eggshell fill, near-black text, a pill with a
  1px border — and the two spark colours are quarantined to imagery. Strip the
  pictures from any screen and what is left is entirely warm monochrome.

  Three documents make this checkable rather than a matter of taste:
  `docs/design/BAR.md` (the mechanisms), `docs/design/DESIGN-SYSTEM.md` (the
  binding tokens — a screen that disagrees with it is wrong) and
  `docs/design/STATUS.md` (decisions and what is still open).

  The KDF and cipher option cards now carry `aria-pressed`, so selection is
  machine-readable rather than a paint detail; the logo, PWA icons, theme
  colour and social card follow, and both brand artifacts regenerate from
  source — `scripts/make-icons.mjs` from `public/logo.svg`,
  `scripts/make-og-card.mjs` from `scripts/og-card-template.html` — each
  reading its own output back and refusing to ship a frame that did not land
  on the canvas.

- **`npm run test:palette`, and it runs in CI.** The design system's core
  claim — no cool or neutral greys anywhere — is trivial to write down and
  impossible to keep by proofreading, because a translucent white over a warm
  ground pulls it toward neutral and no one reading a class name would see it.
  So the gate walks the *rendered* page across six views, resolves every
  painted colour through a canvas (Tailwind v4 emits its default palette in
  `oklch`, and an earlier version that parsed only `rgb()` let an injected
  slate grey through a passing run), and fails on anything the design document
  does not name. White and black are refused at any fraction. A colour it
  cannot resolve is a failure, never a silent skip.

- **Diceware passphrase generator.** Seven words drawn uniformly from the EFF
  Long Wordlist with rejection sampling — 90 bits, stated exactly. The wordlist
  is fetched from three independent redistributions that must agree on the full
  ordered sequence, and `npm run test:wordlist` re-derives EFF's own file
  checksum from the shipped array, offline, in CI. Closes the enhancement left
  open under KM-02.
- **`docs/FORMAT-V2-DESIGN.md`** — the KEYM v2 container, specified before it
  was built. Written first, implemented twice from the document alone (the
  TypeScript in `src/lib/keym-v2.ts` and `reference/keym2.py`), and since
  Phase 3 it is the format the app writes. KEYM v1 is unchanged and stays
  readable: the version byte dispatches, and the frozen fixtures prove it.
- **`docs/FORMAT-V3-DESIGN.md`** — KEYM v3, specified as a delta on v2, and
  implemented in `reference/keym2.py` behind an opt-in. v3 authenticates the
  slot table as a whole, which v2 does not: a v2 table is authenticated
  slot-by-slot, so anyone who can write the file can **delete a slot** and the
  container still opens normally for everyone else. The owner sees their data
  and has no way to notice that an heir's recovery path is gone. That attack was
  reproduced before anything was designed; the other two tried — reordering and
  transplanting a slot — turned out to be inert, and the document says so rather
  than claiming defeated attacks.

  The fix is a `slot_table_mac`: HMAC-SHA-256 under
  `HKDF(master_key, "keymaker.v3.slot-table")` over the core header, the slot
  count and every slot record, plus a 16-byte `container_id` that makes each
  container's AAD unique. Recomputing it needs only the master key, which
  unwrapping any one slot already yields — so a table stays editable by someone
  holding one secret, which is the property `keym-v2.ts` protects at
  `WRAP_NONCE` and which any v3 design had to keep.

  On a mismatch the reader **still returns the plaintext** and reports that the
  table is not authentic. Refusing would turn detectable tampering into a lost
  backup, which is the worse outcome; the payload is independently authenticated
  and is not what changed. This is the one exception to the generic-error rule,
  and it leaks nothing — the check runs only after a secret has already opened a
  slot.

  Python writes v2 by default and v3 on request (`--v3`). Until the TypeScript
  core writes v3 too, defaulting to it would leave the byte-for-byte conformance
  job with nothing to compare against, which would weaken the one test that
  proves the two implementations agree.

  **The TypeScript core now writes and reads v3 as well**, and the two
  implementations are held to the same bytes: `crosstest2.py` compares v3
  containers across all six KDF and cipher combinations, both sides reproduce
  the vector published in §8 of the design document, and an enrolment performed
  by the TypeScript is byte-identical to the same enrolment performed by the
  reference — which is what actually pins the MAC, since the two decode each
  other's containers happily even when they disagree about how to write one.
  The §5.2 verdict is cross-checked too: the reference writes a container, strips
  a slot out of it, and the TypeScript must reach the same three-state answer.
  **v3 is now frozen into the fixture corpus**, which is what turns the format
  from implemented into promised. Thirteen new vectors: six across every KDF and
  cipher pair, three share sets and three passkey slots — the enrolment paths,
  because §5.3's re-seal is the work v3 adds and a MAC that verified only on the
  day it was written would look identical to a correct one — and one container
  with an heir's slot cut out of it. Both implementations open all thirteen and
  agree on the §5.2 verdict for each.

  That stripped vector is §1.1's attack frozen as bytes, and the corpus is where
  it belongs rather than only in a test that builds one at runtime: a detection
  checked against a container the same code produced can agree with itself. It
  asserts the whole of §5.2 — the plaintext still comes back, the report still
  says the table changed, and the heir whose slot was cut is locked out for
  good.

  **The app can now open a v3 container at all.** `detectFormat` named only v2
  and v1, so `decryptData` routed version 3 to the v1 path and refused it as
  "a newer KEYM version" — a reader turning away a format it had already
  implemented, and a plain violation of §6. The container parser had learned
  0x03; the dispatcher in front of it had not. Both are named now, and the
  §5.2 verdict travels out through the worker to the screen, because a report
  that stops inside the crypto core is not reported to anyone: opening a
  container whose slot table has changed now says so, in as many words, without
  claiming to know which unlock method moved.

  **Both implementations now write v3 by default.** New backups carry an
  authenticated slot table; nothing rewrites an existing file, and v1 and v2
  containers open exactly as before.

  What gated this was not the format but the readers. Three of them open a
  Keymaker backup, and only two can ever be updated: the app and `keym2.py`.
  The third is the decryptor inside a §7.2 self-extracting page, which travels
  *in* the backup — a page written today runs the reader it was born with for as
  long as the file exists. That reader was v2-only, so moving the default before
  teaching it v3 would have made every page exported afterwards a backup with no
  way into it. It now reads both, and reports §5.2's verdict on its own face:
  a page whose slot table has changed still opens, and says so.

  Two more places had learned v2's layout by hand and had to be shown the
  version byte. The page *builder*'s subset check read `slot_count` from offset
  8, which in v3 is the first byte of `container_id` — it answered "the password
  slot uses Argon2id" for a PBKDF2 container, because it was walking the header
  as though it were the slot table. `isKeym2Binary` compared against "the
  version we write" rather than naming v2 and v3, so the flip would have made it
  stop recognising every v2 backup in existence.



### Changed
- **The reproducibility claim now matches what is checked.** The gate built
  twice on one runner, which answers "is the build a function of its source"
  and not "does *my* machine reproduce your bytes" — the question a verifier is
  actually asking. `verify:reproducible` now varies the clock, the locale and
  `HOME` between its two builds, and a new `reproducible-elsewhere` matrix
  rebuilds the same commit on separate runners under a different checkout path
  and a different Node major, comparing manifests. `docs/VERIFYING.md` states
  what each gate covers, and says plainly that a different OS or CPU
  architecture is not among it.
- **The deployed layout is tested.** The browser suite serves `out/` at the
  origin root; GitHub Pages serves it from `/Keymaker-v2/`, which is a different
  set of asset URLs and was never loaded in a browser. the base-path browser run
  builds the export the way `deploy.yml` builds it and checks that no URL the
  page declares or requests escapes the prefix, that the crypto worker really
  loads (a 404 there silently moves derivation onto the main thread rather than
  failing), and that the service worker registers in scope. The base path is
  read out of the workflow, so the gate follows the deployment.
- **Service-worker updates now wait for the user.** A new version installs and
  stops; the page offers a reload and only the user's click promotes it.
  Previously `skipWaiting()` plus `clients.claim()` replaced the running
  version underneath an open tab and evicted its cache, which could break a
  lazily imported crypto chunk part-way through an encryption (KM-25).
- The password policy gate now accepts a secret on provenance when Keymaker
  generated it, instead of re-judging it on morphology. Without this, a uniform
  seven-word draw that happened to repeat a word — about one in 370 — would
  have been certified at 90 bits in the UI and then refused by the Encrypt
  button.
- The update banner is a `<button>` rather than a `<div>` with a click handler,
  so the update path is reachable from the keyboard.
- The build emits a precache manifest and the service worker installs every
  content-hashed chunk, rather than caching whatever the fetch handler happens
  to intercept.

### Fixed
- `resetState()` did not clear the "this password came from the CSPRNG" flag.
- **Offline support was resting on the browser's HTTP cache** (KM-26). With the
  worker no longer seizing control on install, chunks fetched before it took
  over were never cached: 3 of 17 on a first visit. The offline tests passed
  anyway, because Chromium's HTTP cache answered — a cache the browser may
  evict at any time. Now 17 of 17, with a browser test that counts what the
  worker itself holds.
- Screenshots in the README showed a password row that no longer exists.
- **Documentation still called KEYM v2 a proposal.** `docs/FORMAT-V2-DESIGN.md`
  was titled "Design Proposal" and opened by saying nothing in `src/` writes the
  format — while the app writes it, the footer says so, and the paper vault
  prints that document's path as the specification. It is now titled and
  written as the normative specification it has been since Phase 3, with §9
  recording that the format is frozen. `docs/FORMAT.md` said the same thing and
  no longer does. The file keeps its `-DESIGN` name deliberately: printed paper
  vaults and self-extracting pages already cite that path.
  `scripts/capture-screenshots.mjs` regenerates them from the production
  export, so the next UI change is cheap to reflect.

## Keymaker v1.0.0

First Keymaker release, forked from IttyBitz v2.8.0 (the previous
RELEASE-NOTES-*.md history is consolidated into this file).

### Rebrand
- Renamed to **Keymaker** (app title, PWA manifest, package name, docs).
- New visual identity: deep amber/bronze key motif; `.keym` file extension;
  `KEYM1:` prefix for encrypted text blobs.

### New crypto core (KEYM v1)
- Self-describing, AAD-authenticated container header (KDF id, cipher id,
  KDF params, key-file flag) — decryption needs no options.
- Argon2id KDF (via hash-wasm) alongside PBKDF2-HMAC-SHA-256 (1M iters).
- ChaCha20-Poly1305 (via @noble/ciphers) alongside AES-256-GCM, plus chained
  AES-256-GCM → ChaCha20-Poly1305 with HKDF-derived independent subkeys.
- Transparent legacy support: IttyBitz IBTZ v1 and headerless v0 payloads
  (files and bare base64 blobs) decrypt as before, with an import notice.

### UI/UX
- Collapsible **Advanced** section on the Encrypt tab: KDF choice with
  Argon2id parameter sliders, cipher choice with explanations, key-file
  toggle, filename obscuring, and an effective-configuration summary.
- New **Tools** tab with a dice entropy calculator (ported from Morpheus):
  bits per roll, rolls needed for the 128-bit floor / 256-bit target,
  progress bar, verdict, and educational context.
- Encrypt-side secret field now defaults to blurred (matching decrypt side).
- Entropy-aware password strength: 4+ word passphrases count as strong even
  without symbol/uppercase classes.
- Post-decryption info line shows the detected container format and
  parameters.
