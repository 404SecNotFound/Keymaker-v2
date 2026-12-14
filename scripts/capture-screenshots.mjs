#!/usr/bin/env node
/**
 * Recapture the README screenshots from the production export.
 *
 * Run after `npm run build`:
 *   node scripts/static-server.mjs out 4323 &
 *   node scripts/capture-screenshots.mjs
 *
 * Why this exists as a script rather than a manual pass: the README leads with
 * a screenshot of the encrypt panel, and the panel's controls change. A shot
 * showing a button that has since been renamed is worse than no shot — it is a
 * confident, wrong answer to "what does this look like". Regenerating has to be
 * cheap enough that it actually happens.
 *
 * Framing is fixed here (1180 CSS wide at DPR 2) so re-runs produce drop-in
 * replacements rather than images that shift every time.
 *
 * Viewport crops, never fullPage: the footer is sticky, and a fullPage capture
 * paints a ghost copy of it across the top of the hero.
 */
import { chromium } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const HERE = dirname(fileURLToPath(import.meta.url));
const SHOTS = join(HERE, '..', 'docs', 'screenshots');
const BASE = process.env.KEYMAKER_SHOT_URL || 'http://127.0.0.1:4323';

const VIEWPORT = { width: 1180, height: 1140 };
const SCALE = 2;

const browser = await chromium.launch({ executablePath: !process.env.CI ? process.env.KEYMAKER_BROWSER_PATH : undefined });
const context = await browser.newContext({
  viewport: VIEWPORT,
  deviceScaleFactor: SCALE,
  colorScheme: 'dark',
  reducedMotion: 'reduce',
});
// The documentation's screenshots show the whole form. The guide is on for a
// new visitor, so this context is a visitor who has switched it off.
await context.addInitScript(() => {
  try {
    window.localStorage.setItem('keymaker.guided', 'off');
  } catch {}
});
const page = await context.newPage();

const visible = (l) => l.locator('visible=true').first();

async function settle() {
  // Fonts drive layout; capturing before they load produces a shot with
  // different metrics than any user will ever see.
  await page.evaluate(() => document.fonts.ready);
  await page.evaluate(async () => {
    await Promise.all(document.getAnimations().filter((a) =>
      a.effect?.getComputedTiming().iterations !== Infinity
    ).map((a) => a.finished.catch(() => undefined)));
    await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  });
}

/**
 * Capture the band of page running from the top of `from` to the bottom of `to`.
 *
 * The walkthrough shots have to frame a named stretch of a long scrolling
 * column — "the Advanced panel", "the result" — and a plain viewport capture
 * frames wherever the last click happened to scroll to. That is how the first
 * attempt at these cropped the KDF cards off the top of the very panel the
 * shot existed to show.
 *
 * Clipped rather than fullPage, for the reason at the top of this file: a
 * fullPage capture paints a ghost of the sticky footer across the page.
 */
async function shotRegion(from, to, path, pad = 20) {
  // Scrolled to the top of the viewport, then eased down past the sticky
  // header — not scrollIntoViewIfNeeded, which leaves an anchor that is
  // already on screen where it is, so a band that starts low is cut off at
  // the bottom. That is how the receipt, arriving above the result, pushed
  // the container's last lines out of walkthrough-3. The clip is relative to
  // the anchors, so shots that already fit are unchanged by this.
  await from.evaluate((el) => el.scrollIntoView({ block: 'start' }));
  await page.evaluate((p) => window.scrollBy(0, -p), pad + 8 + 64);
  await settle();
  const a = await from.boundingBox();
  const b = await to.boundingBox();
  if (!a || !b) throw new Error(`shotRegion: ${path} — an anchor has no bounding box`);
  const { width, height: vh } = page.viewportSize();
  const y = Math.max(0, a.y - pad);
  const height = Math.min(b.y + b.height + pad - y, vh - y);
  if (height <= 0) throw new Error(`shotRegion: ${path} — anchors are not both on screen`);
  await page.screenshot({ path, clip: { x: 0, y, width, height } });
}

// Use a new visitor context so the expert shots keep their own preference.
async function captureFileGuide() {
  const guide = await browser.newPage({
    viewport: { width: VIEWPORT.width, height: 880 },
    deviceScaleFactor: SCALE, colorScheme: 'dark', reducedMotion: 'reduce',
  });
  try {
    const passphrase = 'Fictional-itinerary-2026-dummy-only!';
    const press = (name) => guide.getByRole('button', { name, exact: true }).click();
    const capture = async (scene) => {
      await guide.locator(`.kc-showcase[data-scene="${scene}"]`).waitFor();
      await guide.evaluate(async () => {
        await document.fonts.ready;
        await document.querySelector('.kc-board img').decode();
        window.scrollTo(0, 0);
      });
      await guide.screenshot({ path: join(SHOTS, `file-guide-${scene}.png`) });
    };
    await guide.goto(BASE);
    await capture('tray');
    await guide.locator('#encrypt-file').setInputFiles({
      name: 'Itinerary.txt', mimeType: 'text/plain', buffer: Buffer.from('Museum at 10. Lunch by the river.'),
    });
    await press('Set passphrase');
    await guide.getByPlaceholder('Enter a strong password').fill(passphrase);
    await press('Review backup');
    const pending = guide.waitForEvent('download');
    await press('Encrypt & save');
    const download = await pending;
    await capture('saved');
    await press('Verify saved backup');
    await guide.locator('#decrypt-file').setInputFiles({
      name: download.suggestedFilename(), mimeType: 'application/octet-stream',
      buffer: await readFile(await download.path()),
    });
    await guide.getByPlaceholder('Enter decryption password').fill(passphrase);
    await press('Verify backup');
    await capture('matched');
  } finally {
    await guide.close();
  }
}

try {
  await captureFileGuide();
  // ---- 01: landing, File mode, untouched ----
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await settle();
  await page.screenshot({ path: join(SHOTS, '01-landing.png') });
  console.log('captured 01-landing.png');

  // ---- 10: the word passphrase generator, with its entropy statement ----
  // Text mode, and a taller viewport so the button row, the entropy line and
  // the toast are all in one frame.
  await page.setViewportSize({ width: 1180, height: 1340 });
  await visible(page.getByRole('button', { name: 'Text', exact: true })).click();
  // Ordinary prose, deliberately not BIP-39 words: seed detection would put a
  // red border on the field and the shot would read as an error state.
  await visible(page.getByPlaceholder('Enter text to encrypt')).fill(
    'Safe deposit box 447, Nationwide, Cheapside branch. Spare key with Rachel.'
  );
  await visible(page.getByRole('button', { name: /^Passphrase$/ })).click();
  // Reveal it — a blurred field would show nothing worth screenshotting.
  // The name is the aria-label, not the visible text: U25 gave this toggle
  // `aria-label="Show password"` so a screen reader stops hearing "Show,
  // button" in both states. This script was still matching /^Show$/ and had
  // been failing since — nothing ran it, so nothing said so.
  await visible(page.getByRole('button', { name: /^(Show|Hide) password$/ })).click();
  await settle();
  await page.screenshot({ path: join(SHOTS, '10-passphrase-generator.png') });
  console.log('captured 10-passphrase-generator.png');

  // ---- README panels ----
  //
  // Seven shots the README leans on that this script did not cover. It
  // regenerated 01 and 10 and left the rest to be taken by hand, which is the
  // failure the header warns about: they were still showing the previous
  // visual identity months after the app stopped looking like that. A shot
  // nothing regenerates is a shot that goes stale silently.

  // The canonical all-zeros BIP-39 vector, so nothing here is a real wallet.
  const SEED =
    'abandon abandon abandon abandon abandon abandon ' +
    'abandon abandon abandon abandon abandon about';

  // ---- 02: BIP-39 detection. The README's point is that the field reports
  // what it found through its border rather than announcing "valid seed
  // phrase" in words, so the shot is the field itself. ----
  await page.setViewportSize({ width: 1180, height: 1340 });
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await visible(page.getByRole('button', { name: 'Text', exact: true })).click();
  const seedField = visible(page.getByPlaceholder('Enter text to encrypt'));
  await seedField.fill(SEED);
  await settle();
  await shotRegion(seedField, seedField, join(SHOTS, '02-seed-detection.png'), 28);
  console.log('captured 02-seed-detection.png');

  // ---- 11: Seed Phrase mode, with one word wrong on purpose. The status
  // line naming the position and the word meant is the feature, so the band
  // runs from the grid's header to that line. Revealed, because a blurred
  // grid shows nothing worth a screenshot. ----
  await visible(page.getByRole('button', { name: 'Seed phrase', exact: true })).click();
  const gridWords = 'legal winner thank year wave sausage wotrh useful legal winner thank yellow'.split(' ');
  for (const [i, w] of gridWords.entries()) {
    await visible(page.getByRole('combobox', { name: `Word ${i + 1}`, exact: true })).fill(w);
  }
  await visible(page.getByRole('combobox', { name: 'Word 12', exact: true })).blur();
  await visible(page.getByRole('button', { name: 'Show secret text' })).click();
  await settle();
  await shotRegion(
    visible(page.getByTestId('seed-mode')),
    page.getByTestId('seed-grid-status'),
    join(SHOTS, '11-seed-mode.png'),
    28
  );
  console.log('captured 11-seed-mode.png');
  // Back to the textarea, holding the valid phrase again: the SeedQR shot
  // below seals whatever the text box holds, and the grid left a misspelt
  // one in it.
  await visible(page.getByRole('button', { name: 'Text', exact: true })).click();
  await seedField.fill(SEED);
  await settle();

  // ---- 08: the SeedQR dialog, captured before Reveal — the reveal step is
  // the feature, and a shot of an exposed QR would undercut the thing the
  // dialog exists to make deliberate.
  //
  // This needs a full round trip: the SeedQR offer hangs off the *decrypted*
  // output (decryptedQrStatus), not off typing a seed into the encrypt box.
  // An earlier draft of this shot reached for the button on the encrypt side
  // and timed out, because there is no button there to find.
  const SEED_PASSWORD = 'Ridge-Blender-Oakwood-Marina-72!';
  await visible(page.getByPlaceholder('Enter a strong password')).fill(SEED_PASSWORD);
  await visible(page.getByRole('button', { name: /^Encrypt Text$/i })).click();
  await page.waitForFunction(
    () => {
      const el = document.querySelector('#output-text');
      return !!el && el.value.startsWith('keym2:');
    },
    null,
    { timeout: 90_000 }
  );
  const seedContainer = await page.evaluate(() => document.querySelector('#output-text').value);

  await visible(page.getByRole('tab', { name: 'Decrypt' })).click();
  await visible(page.getByRole('button', { name: 'Text', exact: true })).click();
  await visible(page.getByPlaceholder('Enter text to decrypt')).fill(seedContainer);
  await visible(page.getByPlaceholder('Enter decryption password')).fill(SEED_PASSWORD);
  await visible(page.getByRole('button', { name: /^Decrypt Text$/i })).click();
  await page.waitForFunction(
    (s) => {
      const el = document.querySelector('#output-text');
      return !!el && el.value === s;
    },
    SEED,
    { timeout: 90_000 }
  );
  const seedQr = visible(page.getByTitle(/Show SeedQR/i));
  await seedQr.waitFor({ timeout: 30_000 });
  await seedQr.click();
  await visible(page.getByRole('button', { name: /^Reveal QR$/ })).waitFor({ timeout: 30_000 });
  await settle();
  // Viewport-width band, not an element capture: the dialog is fixed and
  // centred, so shotRegion frames it on its scrim at the same 2360px width as
  // every other shot. An element .screenshot() here produced a 1024px-wide
  // edge-to-edge crop that read as ragged beside the full-width panels.
  await shotRegion(
    visible(page.locator('[role="dialog"]')),
    visible(page.locator('[role="dialog"]')),
    join(SHOTS, '08-seedqr.png'),
    28
  );
  console.log('captured 08-seedqr.png');
  await page.keyboard.press('Escape');

  // ---- 05, 03, 04: the Advanced panel whole, then the two decisions inside
  // it the README spends the most words on. ----
  await page.setViewportSize({ width: 1180, height: 1800 });
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await visible(page.getByRole('button', { name: 'Text', exact: true })).click();
  await visible(page.getByPlaceholder('Enter text to encrypt')).fill(
    'Safe deposit box 447, Nationwide, Cheapside branch. Spare key with Rachel.'
  );
  await visible(page.getByRole('button', { name: /^Advanced/ })).click();
  await visible(page.getByRole('button').filter({ hasText: 'Argon2id' })).click();
  await settle();
  await shotRegion(
    visible(page.getByText('Key derivation', { exact: true })),
    visible(page.getByText(/^Effective configuration:/)),
    join(SHOTS, '05-advanced-panel.png')
  );
  console.log('captured 05-advanced-panel.png');

  await shotRegion(
    visible(page.getByText('Key derivation', { exact: true })),
    visible(page.getByLabel('Argon2id parallelism')),
    join(SHOTS, '03-kdf-argon2id.png')
  );
  console.log('captured 03-kdf-argon2id.png');

  await visible(page.getByRole('button').filter({ hasText: 'AES \u2192 ChaCha (chained)' })).click();
  await settle();
  await shotRegion(
    visible(page.getByText('Cipher', { exact: true })),
    visible(page.getByText(/^Effective configuration:/)),
    join(SHOTS, '04-cipher-chained.png')
  );
  console.log('captured 04-cipher-chained.png');

  // ---- 09: the dice calculator, mid-count rather than finished — the README
  // asks "how many rolls for 128 or 256 bits", so the shot should be showing
  // the answer accumulating. ----
  await page.setViewportSize({ width: 1180, height: 1340 });
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await visible(page.getByRole('tab', { name: 'Tools' })).click();
  await visible(page.getByLabel('Dice sides')).fill('6');
  await visible(page.getByLabel('Rolls completed')).fill('60');
  await settle();
  // Anchored below the progress bar, not on /bit target/: that matched the
  // target *button*, which sits on the same row as the sides input, and the
  // shot came out a single row tall.
  await shotRegion(
    visible(page.getByText('Dice sides', { exact: true })),
    visible(page.getByText(/^128-bit floor @/)),
    join(SHOTS, '09-dice-entropy.png'),
    28
  );
  console.log('captured 09-dice-entropy.png');

  // ---- 12: the Audio (encrypted carrier) tab, Pack side, with the honest
  // "this is a carrier, not a hiding place" banner and the controls that seal a
  // secret into a carrier. Framed from the heading to the primary button so the
  // band is the whole workflow in one panel. ----
  await page.setViewportSize({ width: 1180, height: 1600 });
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await visible(page.getByRole('tab', { name: 'Audio' })).click();
  await visible(page.getByPlaceholder('Enter the secret text to pack in…')).fill(
    'The safe-deposit key is with Rachel. Recovery codes: 4471-0092, 8823-5510.'
  );
  await settle();
  await shotRegion(
    visible(page.getByRole('heading', { name: 'Encrypted audio carrier' })),
    visible(page.getByRole('button', { name: 'Pack into audio & download WAV' })),
    join(SHOTS, '12-audio-stego.png'),
    28
  );
  console.log('captured 12-audio-stego.png');

  // ---- docs/WALKTHROUGH.md ----
  //
  // Four shots, in the order the walkthrough tells the story. Captured here
  // rather than taken by hand for the reason at the top of this file, and it
  // binds harder for the walkthrough than for the README: the walkthrough
  // tells someone which control to click *next*, so a stale image is a wrong
  // instruction rather than a dated illustration.
  //
  // tests/browser/walkthrough.spec.ts drives the same path and asserts the
  // outcomes, so the prose and the images fail together rather than one of
  // them rotting quietly.
  const WT_SECRET =
    'Emergency kit — the password manager master password is in the sealed\n' +
    'envelope in the safe. Recovery codes: 4471-0092, 8823-5510, 6104-7735.';
  const WT_PASSWORD = 'Ridge-Blender-Oakwood-Marina-72!';

  // A tall viewport so a whole panel fits in one frame; shotRegion clips the
  // band that matters, so the extra height costs nothing in the output.
  await page.setViewportSize({ width: 1180, height: 1800 });
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await visible(page.getByRole('button', { name: 'Text', exact: true })).click();
  await visible(page.getByPlaceholder('Enter text to encrypt')).fill(WT_SECRET);

  // 1: the Advanced panel — the KDF, the cipher, and the "Effective
  // configuration" line that states in one string what the container will say
  // about itself when it is opened years later.
  await visible(page.getByRole('button', { name: /^Advanced/ })).click();
  await visible(page.getByRole('button').filter({ hasText: 'Argon2id' })).click();
  await visible(page.getByRole('button').filter({ hasText: 'AES \u2192 ChaCha (chained)' })).click();
  await shotRegion(
    visible(page.getByText('Key derivation', { exact: true })),
    visible(page.getByText(/^Effective configuration:/)),
    join(SHOTS, 'walkthrough-1-protection.png')
  );
  console.log('captured walkthrough-1-protection.png');

  // 2: the password field and what the app is willing to say about it — a
  // policy floor, deliberately not a strength score. Revealed, because a
  // blurred field illustrates nothing.
  await visible(page.getByRole('button', { name: /^Advanced/ })).click();
  await visible(page.getByPlaceholder('Enter a strong password')).fill(WT_PASSWORD);
  await visible(page.getByRole('button', { name: /^(Show|Hide) password$/ })).click();
  await shotRegion(
    visible(page.getByPlaceholder('Enter text to encrypt')),
    visible(page.getByRole('button', { name: /^Encrypt Text$/i })),
    join(SHOTS, 'walkthrough-2-password.png')
  );
  console.log('captured walkthrough-2-password.png');

  // 3: the container. The shot that shows what the reader is meant to keep —
  // and, above it, the receipt that says what was written and how it is
  // protected. Framed from the receipt rather than from the Result label:
  // the receipt is the moment of completion, and a band that started below
  // it was pushed off the bottom of the viewport by it.
  await visible(page.getByRole('button', { name: /^Encrypt Text$/i })).click();
  await page.waitForFunction(
    () => {
      const el = document.querySelector('#output-text');
      return !!el && el.value.startsWith('keym2:');
    },
    null,
    { timeout: 90_000 }
  );
  await shotRegion(
    page.getByTestId('seal-receipt'),
    page.locator('#output-text'),
    join(SHOTS, 'walkthrough-3-container.png')
  );
  console.log('captured walkthrough-3-container.png');

  const container = await page.evaluate(() => document.querySelector('#output-text').value);

  // 4: verify-only. The step the walkthrough argues hardest for — proving the
  // backup opens while the original is still there to re-make it from.
  await visible(page.getByRole('tab', { name: 'Decrypt' })).click();
  await visible(page.getByRole('button', { name: 'Text', exact: true })).click();
  await visible(page.getByPlaceholder('Enter text to decrypt')).fill(container);
  await visible(page.getByPlaceholder('Enter decryption password')).fill(WT_PASSWORD);

  // ---- 07: what the app reads back out of a container it has been handed,
  // before it has been given the chance to open it. Captured here rather than
  // in its own pass because it needs a real container, and the walkthrough has
  // just made one — a second Argon2id encryption to photograph the same panel
  // would cost a minute of CI for nothing.
  // The README says this shot shows the parameters read back from the header.
  // Since Section 06c those are behind the "Format detail" switch, off by
  // default, so it is turned on for this one capture and off again after, and
  // every other shot shows the page as a first visit does.
  const formatDetail = visible(page.getByTestId('format-detail-switch'));
  await formatDetail.click();
  await settle();
  // Viewport-width band, not an element capture, so this matches the other
  // panel shots at 2360px wide with even padding rather than the 960px
  // edge-to-edge crop the element .screenshot() produced.
  await shotRegion(
    visible(page.getByTestId('container-inspector')),
    visible(page.getByTestId('container-inspector')),
    join(SHOTS, '07-decrypt-detection.png'),
    28
  );
  console.log('captured 07-decrypt-detection.png');
  await formatDetail.click();

  await visible(page.getByLabel(/Verify only/i)).click();
  await visible(page.getByRole('button', { name: /^Verify Text$/i })).click();
  // The result panel, not any text containing "opens" — the toggle's own
  // description says "still opens with this password", and matching that
  // produced a shot of the toggle and nothing else.
  const verdict = visible(page.getByRole('status').filter({ hasText: /backup opens/i }));
  await verdict.waitFor({ timeout: 90_000 });
  await shotRegion(
    visible(page.getByLabel(/Verify only/i)),
    verdict,
    join(SHOTS, 'walkthrough-4-verified.png')
  );
  console.log('captured walkthrough-4-verified.png');

  // ---- Section 06. What the page knows about the backup after that verify.
  // The walkthrough pasted the page's own container, so the verify matched
  // the backup it made: the steps show the recovery test as done, and the
  // saved copy as not yet checked, because nothing was saved.
  //
  // 14: a password typed after the check is a new attempt, and the result
  // says it no longer describes what is entered.
  const passwordAgain = visible(page.getByPlaceholder('Enter decryption password'));
  await passwordAgain.fill('a different password, typed after the check');
  const staleNotice = visible(page.getByTestId('verify-stale'));
  await staleNotice.waitFor();
  await settle();
  await shotRegion(staleNotice, staleNotice, join(SHOTS, '14-verify-stale.png'), 28);
  console.log('captured 14-verify-stale.png');
  await passwordAgain.fill('');

  // 13: the Recovery tab still has the backup, now tested.
  await visible(page.getByRole('tab', { name: 'Recovery', exact: true })).click();
  const current = visible(page.locator('section[aria-labelledby="recovery-current-title"]'));
  await current.waitFor();
  await settle();
  await shotRegion(current, current, join(SHOTS, '13-recovery-tested.png'), 28);
  console.log('captured 13-recovery-tested.png');

  // walkthrough-5: back on Encrypt, the steps.
  await visible(page.getByRole('tab', { name: 'Encrypt', exact: true })).click();
  const steps = visible(page.getByTestId('workflow-steps'));
  await steps.waitFor();
  await settle();
  await shotRegion(steps, steps, join(SHOTS, 'walkthrough-5-steps.png'), 28);
  console.log('captured walkthrough-5-steps.png');
} finally {
  await context.close();
  await browser.close();
}
