import { test, expect, type Page } from "@playwright/test";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encryptText, decryptText, useTextMode, STRONG_PASSWORD } from "./helpers";

/**
 * Decrypted text and recovery strips must not reach the browser's
 * session-restore files.
 *
 * Chromium saves the value of every form control it may restore into
 * `Default/Sessions/Session_*` in the profile, in clear UTF-16, a few seconds
 * after it changes. It skips password fields and any control marked
 * `autocomplete="off"`. The Result box, the shares box and the rehearsal box
 * were textareas without that attribute, so a decrypted secret was on disk
 * eight seconds after Decrypt, survived "Wipe now", and was copied into
 * `Tabs_*` on close, where it survived three relaunches (UI-1 in the
 * 2026-12-11 review).
 *
 * The first test pins the attribute on every textarea the app renders, in
 * every engine. The second reads the files Chromium actually wrote. A textarea
 * injected after the decrypt, without the attribute, is the control: once its
 * marker is on disk, Chromium has saved a snapshot taken after the plaintext
 * was on screen, so the plaintext's absence from that snapshot is a result
 * rather than a race.
 */

async function textareasWithoutAutocompleteOff(page: Page): Promise<string[]> {
  return page.$$eval("textarea", (els) =>
    els
      .filter((e) => e.getAttribute("autocomplete") !== "off")
      .map((e) => e.id || e.getAttribute("aria-label") || e.outerHTML.slice(0, 80))
  );
}

test("every textarea is excluded from form restore", async ({ page }) => {
  await page.goto("/");
  await useTextMode(page);
  expect(await textareasWithoutAutocompleteOff(page), "encrypt view").toEqual([]);

  const secret = "session restore marker legal winner thank year wave";
  const armored = await encryptText(page, secret, STRONG_PASSWORD);
  expect(await textareasWithoutAutocompleteOff(page), "encrypt result").toEqual([]);

  const plain = await decryptText(page, armored, STRONG_PASSWORD);
  expect(plain).toBe(secret);
  await expect(page.locator("#output-text")).toHaveAttribute("autocomplete", "off");
  expect(await textareasWithoutAutocompleteOff(page), "decrypt result").toEqual([]);

  await page.getByRole("button", { name: "Use recovery shares", exact: true }).click();
  await expect(page.locator("#share-input")).toHaveAttribute("autocomplete", "off");
  expect(await textareasWithoutAutocompleteOff(page), "shares view").toEqual([]);
});

function profileHolds(dir: string, marker: string): string[] {
  const needles = [Buffer.from(marker, "utf8"), Buffer.from(marker, "utf16le")];
  const hits: string[] = [];
  const walk = (d: string) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) {
        let b: Buffer;
        try {
          b = readFileSync(p);
        } catch {
          continue;
        }
        if (needles.some((n) => b.includes(n))) hits.push(p.slice(dir.length + 1));
      }
    }
  };
  walk(dir);
  return hits;
}

test("a decrypted secret and a typed strip do not reach the session files", async ({
  browserName,
  playwright,
  baseURL,
  launchOptions,
}) => {
  test.skip(browserName !== "chromium", "the session-restore file format read here is Chromium's");
  test.setTimeout(180_000);

  const id = Math.random().toString(36).slice(2, 8).toUpperCase();
  const PLAIN = `QPLAIN${id}ZQ`;
  const SHARE = `QSHARE${id}ZQ`;
  const CONTROL = `QCTL${id}ZQ`;

  const profile = mkdtempSync(join(tmpdir(), "keymaker-session-"));
  // The full browser in its new headless mode, not Playwright's default
  // chromium-headless-shell: the shell has no session service and writes no
  // Session_* file at all, so on it the control below never appears (CI saw
  // exactly that). A local KEYMAKER_BROWSER_PATH executable still wins.
  const context = await playwright.chromium.launchPersistentContext(profile, {
    ...launchOptions,
    channel: "chromium",
    ...(baseURL ? { baseURL } : {}),
  });
  try {
    await context.addInitScript(() => {
      try {
        localStorage.setItem("keymaker.guided", "off");
      } catch {}
    });
    const page = context.pages()[0] ?? (await context.newPage());
    await page.goto("/");
    await useTextMode(page);

    const secret = `${PLAIN} legal winner thank year wave`;
    const armored = await encryptText(page, secret, STRONG_PASSWORD);
    expect(await decryptText(page, armored, STRONG_PASSWORD)).toBe(secret);

    await page.getByRole("button", { name: "Use recovery shares", exact: true }).click();
    await page.locator("#share-input").fill(`KMSHARE2:${SHARE}-1`);

    // The control: a textarea Chromium does restore, filled after everything
    // above. Its marker on disk dates the snapshot.
    await page.evaluate((v: string) => {
      const t = document.createElement("textarea");
      t.id = "session-restore-control";
      document.body.appendChild(t);
      t.value = v;
    }, CONTROL);

    await expect
      .poll(() => profileHolds(profile, CONTROL).length, {
        message: "Chromium never saved a session snapshot, so this test measured nothing",
        timeout: 60_000,
        intervals: [1_000],
      })
      .toBeGreaterThan(0);

    expect(profileHolds(profile, PLAIN), "decrypted text in the profile").toEqual([]);
    expect(profileHolds(profile, SHARE), "a typed strip in the profile").toEqual([]);

    // Closing copies the session into Tabs_*; check that copy too.
    await context.close();
    expect(profileHolds(profile, PLAIN), "decrypted text in the profile after close").toEqual([]);
    expect(profileHolds(profile, SHARE), "a typed strip in the profile after close").toEqual([]);
  } finally {
    await context.close().catch(() => {});
    rmSync(profile, { recursive: true, force: true });
  }
});
