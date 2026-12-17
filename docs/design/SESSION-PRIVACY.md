# Session privacy

## What happens when you step away

| Action | Result |
| --- | --- |
| Switch away from Encrypt or Decrypt until the browser marks the page hidden | Revealed passwords, text, seed words and recovered text return to their masked state. The decrypted QR dialog hides both its preview and the canvas used for PNG export. Revealing the code again takes a separate action. |
| Return after a short absence | The draft and selected input remain. The word picker closes and drops any unfinished choice. A focused seed cell keeps its place. Resume editing to see the word and its suggestions again. |
| Hide or freeze the page during a camera scan | Both readers stop the camera. The recovery scanner discards partial strips. Starting the camera again takes a separate action. |
| Leave the form idle for five minutes | The lock clears passwords, drafts, file selections and decrypted output. An open scanner starts the timer even on an empty form. The last 30 seconds offer **Keep open** in the form and its dialogs. The timer lets an active derivation finish. |
| Navigate away or return from the back-forward cache | On page exit Keymaker clears the working form and stops active worker operations. It ignores late results from work running on the main thread. A restored page repeats the lock check before resuming. |
| Copy something with Keymaker | After 60 seconds Keymaker attempts to overwrite the current entry. This can erase something copied later. A refused write leaves a retry notice. **Clear now** attempts the write immediately. |
| Hide Audio or leave its tab | Audio discards its secret input, password and recovered output. A selected secret file alone also starts the five-minute idle timer. |

The lock preserves an unsaved encrypted text backup and freshly issued
recovery shares while the document survives. If a streamed file is already
in its final close, Keymaker lets that close finish so the receipt and
one-time shares can appear. **Issued shares can remain readable.** Secure them
and dismiss them explicitly. Use **Wipe now** to discard the working form
once you have secured the backup. Files saved to disk, screenshots, synced
copies, clipboard history and the original QR image remain outside this
control.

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
```

[These checks](../../tests/browser/session-privacy.spec.ts) use a virtual
page clock, simulated camera streams and page transitions, an in-memory clipboard and
synthetic input. They leave the system clock and clipboard alone. Both
commands include seed entry and SeedQR. Each verifies a saved download
and recovers the same bytes in a new session. The standalone check also
compares the plaintext with the Python reader.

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
   TalkBack. Confirm that the five-minute timeout still clears an unattended
   draft. Check the announcement and keyboard focus in each dialog.
4. Reopen an actual saved sample for verification. Use a clean session to
   recover it separately and compare the plaintext digest.
5. Hide the page during a recovery scan. Check the camera indicator, return
   and confirm that the scan stays closed. Restart it and check that it has
   no previous strips. Navigate away during encryption and check the form on
   Back for a retained draft or a late result.

A desktop browser at phone width cannot establish any of these device results.
