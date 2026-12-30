# Session privacy

## Privacy profiles

Open **Privacy** (the shield in the top bar), choose a profile and select
**Apply profile**. Use the arrow keys to change the selection. Escape
cancels it. New tabs and reloads start on Standard. A profile stays active
across workspace views, wipes, idle locks and a return to the same cached
document. The choice lives in memory and has no effect on encryption or
the backup format.

| Profile | Lock after inactivity | Attempt to clear the clipboard after a copy |
| --- | --- | --- |
| Standard | 5 minutes | 60 seconds |
| Enhanced | 2 minutes | 30 seconds |
| Maximum | 1 minute | 10 seconds |

Applying a profile is activity. A shorter clipboard timer counts from
the original copy and can expire immediately. A longer timer only applies
to future copies. Finish a pending clipboard write before changing the
profile. The browser may refuse to clear the clipboard. Device history,
clipboard managers and synced copies can retain it even after a successful
clear. Avoid copying sensitive information.

If a copy finishes after a wipe or lock, the page immediately tries to
clear it. A write already handed to the browser cannot be cancelled. Wait
for it to finish before copying again. The shares and decrypted QR dialogs
also show the clipboard controls. A refused clear stays available for retry.

A shorter lock gives you less time to read and transcribe. All three
profiles give the same 30-second warning while the page is running.
**Keep open** renews the idle timer. It leaves the clipboard timer alone.
Secure one-time shares yourself, even on Maximum.

## What happens when you step away

| Action | Result |
| --- | --- |
| Switch away from Encrypt or Decrypt until the browser marks the page hidden | Revealed passwords, text, seed words and recovered text return to their masked state. The decrypted QR dialog hides both its preview and the canvas used for PNG export. Revealing the code again takes a separate action. |
| Return after a short absence | The draft and selected input remain. The word picker closes and drops any unfinished choice. A focused seed cell keeps its place. Resume editing to see the word and its suggestions again. |
| Return after the idle deadline | When the page is visible, the visibility or window focus handler finishes clearing expired inputs before it returns, even if background timers were paused. |
| Hide or freeze the page during a camera scan | Both readers stop the camera. The recovery scanner discards partial strips. Starting the camera again takes a separate action. |
| Reach the selected idle limit | The lock clears passwords, drafts, file selections and decrypted output. An open scanner starts the timer even on an empty form. The last 30 seconds offer **Keep open** in the form and its dialogs. The timer lets an active derivation finish. |
| Navigate away or return from the back-forward cache | On page exit Keymaker clears the working form and stops active worker operations. It ignores late results from work running on the main thread. A restored page repeats the lock check before resuming. |
| Copy something with Keymaker | At the selected deadline Keymaker attempts to overwrite the current entry. This can erase something copied later. A refused write leaves a retry notice. **Clear now** attempts the write immediately. |
| Enter a Dice count or roll log | Either field starts the idle timer even when the main form is empty. Hiding the page or choosing **Wipe now** in the command menu clears both fields. |
| Read a QR image or reassemble paper parts | A wipe or lock discards late results. Editing the text supersedes an unfinished read. |
| Hide Audio or leave its tab | Audio discards its secret input, password and recovered output. A selected secret file alone also starts the selected idle timer. |
| Accept an update in another tab | Idle tabs reload automatically. A tab with work stays open. Finish or discard the work, then choose **Reload now** above the header. |
| Close, reload or navigate away during an operation or with unsaved output | Keymaker requests the browser's leave warning. A browser can suppress it. |
| Choose **Verify this build** from the footer or command menu | The hosted verification instructions open in a new tab. The standalone file keeps its local details panel. |

The lock preserves an unsaved encrypted text backup and freshly issued
recovery shares while the document survives. If a streamed file is already
in its final close, Keymaker lets that close finish so the receipt and
one-time shares can appear. **Issued shares can remain readable.** Secure them
and dismiss them explicitly. Use **Wipe now** to discard the working form
once you have secured the backup. Files saved to disk, screenshots, synced
copies, clipboard history and the original QR image remain outside this
control.

## Updates and leaving the page

The hosted update button waits while the tab has a draft, a selected input,
one-time shares, an unsaved backup, an active operation or a pending
clipboard write, countdown or retry. A partially typed seed word counts.
Audio and Dice can also hold work. Clearing one panel leaves the others
protected. If the form is clear and an update is still waiting, check the
other panels and the clipboard notice.

The [update guard](../../src/hooks/use-update-hold.ts) sets a single empty
attribute on the page. It saves no drafts and sends no values to other
tabs. The [update handler](../../src/app/layout.tsx) checks again when the
new worker takes over, including in the tab that accepted the update.
Once a reload has been deferred, clearing work enables **Reload now**.
It takes a separate action to reload. Masking, wipe and idle rules still
apply. The standalone HTML has no service worker.

A deferred tab still runs its original code. The new service worker can
remove the previous cache, and the server may have replaced those files
too. Features that need an older file for the first time can fail until
you reload, even with a connection.

Both builds request a [browser leave warning](https://developer.mozilla.org/en-US/docs/Web/API/Window/beforeunload_event)
during a backup operation, while one-time shares remain open or while
an encrypted text or seed backup has no recorded export. Dismissing the
shares does not export the backup. The app records a download, print or
save when it starts. Check that it finished and keep a tested copy.
Copying to the clipboard does not count as an export.

The prompt is browser controlled. It can require a gesture and may never
appear, particularly on mobile. Cancelling leaves the backup in place.
Manual navigation can still discard drafts or interrupt clipboard clearing.
The warning requests no storage and the listener is removed when the last
protected operation or result clears.

## Limits

Masking a field changes its appearance. A short absence can leave the value
in the browser, including in the input itself. Assistive technology and a
person with access to the session may still read it. A second visible
window can take focus without hiding the page. The OS can take a preview
before sending [a visibility event](https://developer.mozilla.org/en-US/docs/Web/API/Document/visibilitychange_event).
A clean return does not establish that the preview was private.
Browsers can discard a page without delivering a
[`pagehide` event](https://developer.mozilla.org/en-US/docs/Web/API/Window/pagehide_event).
Save the backup and secure the shares before leaving the page.

Both timers use the earlier of the wall and monotonic deadlines. This lets
the monotonic clock cover a backward system clock correction while the
page is running. The wall clock covers cases where the
[monotonic clock pauses during sleep](https://developer.mozilla.org/en-US/docs/Web/API/Performance/now#ticking_during_sleep).
Moving the system clock forward can expire a session early. A suspended
browser cannot clear anything until it runs again. If both time sources
miss part of an absence, the page cannot reconstruct the missing time.

## Reproduce

Use the repository's locked dependencies, all three Playwright browsers
and the [local builds](../../offline/README.md). Set KEYMAKER_BUILD_ID to
the source revision before building. Use public samples only.

```sh
export KEYMAKER_BASE_PATH=/Keymaker-v2 NEXT_TELEMETRY_DISABLED=1
export KEYMAKER_BUILD_ID="$(git rev-parse HEAD)"
npm run build
npm run build:offline
npm run test:browser -- session-privacy.spec.ts seed-entry.spec.ts seedqr-import.spec.ts worker.spec.ts stream-save.spec.ts --project=chromium --project=firefox --project=webkit
npm run test:offline-ui
npm run test:browser -- sw-update.spec.ts update-hold.spec.ts verify-page.spec.ts --workers=1 --retries=0 --trace=off
```

[These checks](../../tests/browser/session-privacy.spec.ts) use a virtual
page clock, simulated camera streams and page transitions, an in-memory clipboard and
synthetic input. They leave the system clock and clipboard alone. Both
builds check the warning request with an unsaved note and with shares
after a file download. Each verifies a saved seed backup and recovers the
same bytes in a new session. The standalone check also compares the
plaintext with the Python reader.

The last command checks the [reload guard](../../tests/browser/update-hold.spec.ts)
in all three engines. The [three-tab test](../../tests/browser/sw-update.spec.ts)
uses a real local service worker in Chromium, Firefox and macOS WebKit.
It asks the worker controlling the draft which cache it serves and checks
that the same draft remains editable after the update. A further check
delivers a file selection between consent and activation in the accepting
tab. Other WebKit platforms skip the live worker transitions.

## Device review

Use a public test phrase and a disposable password. For each build record
the browser and OS versions, test build digest and the result of each
observation. Do not record personal identifiers or secret values.

1. Try the native file picker, permission denial and retry, camera and a
   printed sample. Compare every imported word before sealing.
2. Switch away while a word is focused, while a password is revealed and
   while the decrypted QR is open. Inspect the system preview, first frame
   on return and first frame after unlocking separately. Record even a brief
   exposure. If the transition is too fast to judge, mark it inconclusive.
3. Try **Keep open** with large text, reduced motion and VoiceOver or
   TalkBack. Confirm that each profile clears an unattended draft
   at its selected deadline. Check the announcement and keyboard focus in each dialog.
4. Reopen an actual saved sample for verification. Use a clean session to
   recover it separately and compare the plaintext digest.
5. Hide the page during a recovery scan. Check the camera indicator, return
   and confirm that the scan stays closed. Restart it and check that it has
   no previous strips. Navigate away during encryption and check the form on
   Back for a retained draft or a late result.
6. With a synthetic note encrypted but unsaved, use **Verify this build**.
   Check that the original tab survives. Attempt a reload from the browser.
   If a warning appears, cancel and compare the backup. Record any missing
   warning separately from the update button checks.

A desktop browser at phone width cannot establish any of these device results.
