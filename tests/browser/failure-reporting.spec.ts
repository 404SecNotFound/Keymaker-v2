import { test, expect, type Page } from "@playwright/test";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import ids from "../primitive-vectors.cjs";
import { visible, useTextMode, selectCrypto, encryptText, STRONG_PASSWORD } from "./helpers";

/**
 * A failure that never looked at the secret must not blame it.
 *
 * Phase 1 established the rule for structural faults: a truncated or
 * tampered file says so, rather than "the password may be incorrect". Two
 * failures were still falling through to that sentence, and both describe
 * the page rather than the file:
 *
 *  - a lazily imported component (the ChaCha20 cipher, the Argon2id library)
 *    that could not be loaded. The loaders rejected with whatever the browser
 *    said about the import, and the v2 slot walk caught that beside a wrong
 *    key: every ChaCha slot or every Argon2id slot was silently skipped, the
 *    walk exhausted, and the user was told to check a password that was never
 *    tried;
 *  - the crypto worker dying with an operation in flight. Every pending
 *    request was failed with a plain Error, and the decrypt path renders any
 *    untyped error as the wrong-password sentence.
 *
 * Both now surface as typed errors with their own message. The first is only
 * reachable in-thread: the worker bundle inlines both libraries, so the chunk
 * only matters when the page derives for itself, which is why that test blocks
 * the Worker constructor the way worker.spec.ts does. Service workers are
 * blocked in these contexts so `page.route` sees every request.
 */

const OUT = resolve(__dirname, "../../out");
const WRONG_PASSWORD = /password or key file may be incorrect/i;

// Match the quoted module export. Call sites destructure the unquoted
// identifier. The library can represent the ChaCha constants as text or words.
function nobleChunk(): string {
  const dir = join(OUT, "_next", "static", "chunks");
  const hits = readdirSync(dir).filter(
    (f) => f.endsWith(".js") && /["'`]chacha20poly1305["'`]/.test(readFileSync(join(dir, f), "utf8"))
  );
  expect(hits, "expected one chunk exporting chacha20poly1305").toHaveLength(1);
  return hits[0]!;
}

async function attemptDecrypt(page: Page, armor: string, password: string) {
  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  await useTextMode(page);
  await visible(page.getByPlaceholder("Enter text to decrypt")).fill(armor);
  await visible(page.getByPlaceholder("Enter decryption password")).fill(password);
  await visible(page.getByRole("button", { name: /^Decrypt Text$/i })).click();
}

test("a cipher that cannot be loaded is named, and the password is not blamed", async ({ browser }) => {
  const chunk = nobleChunk();
  const context = await browser.newContext({ serviceWorkers: "block" });
  const page = await context.newPage();
  try {
    // No worker, so the page derives for itself and the lazy chunk is what
    // carries the cipher. The premise is asserted below.
    const workers: string[] = [];
    page.on("worker", (w) => workers.push(w.url()));
    await page.addInitScript(() => {
      class BlockedWorker {
        constructor() {
          throw new Error("Worker construction blocked by the test");
        }
      }
      Object.defineProperty(window, "Worker", { value: BlockedWorker, configurable: true });
    });

    await page.goto("/");
    await useTextMode(page);
    await selectCrypto(page, "pbkdf2", "chacha");
    const armor = await encryptText(page, "unreachable cipher", STRONG_PASSWORD);
    expect(workers, "the worker was supposed to be unavailable").toHaveLength(0);

    // From here the cipher's chunk is unreachable: the deploy moved under the
    // page, or the network went before the precache had it.
    let blocked = false;
    await page.route(`**/_next/static/chunks/${chunk}`, (route) => {
      blocked = true;
      return route.abort();
    });
    await page.goto("/");
    await attemptDecrypt(page, armor, STRONG_PASSWORD);

    await expect(
      visible(page.getByText(/could not be loaded/i)).first(),
      "the missing cipher was not named"
    ).toBeVisible({ timeout: 30_000 });
    expect(blocked, "the cipher chunk request must actually be blocked").toBe(true);
    await expect(page.getByText(WRONG_PASSWORD)).toHaveCount(0);
  } finally {
    await context.close();
  }
});

/**
 * The page uses a worker only when its probe answer carries the id of the
 * worker built beside it (scripts/build-crypto-worker.mjs), so a stub has to
 * claim that id to be used at all.
 */
const WORKER_BUILD = readFileSync(join(process.cwd(), ".crypto-worker-build-id"), "utf8").trim();

test("a worker that dies mid-operation is named, and the password is not blamed", async ({ browser }) => {
  const fixture = JSON.parse(
    readFileSync(join(process.cwd(), "tests/browser/fixtures/expensive-pbkdf2.json"), "utf8")
  ) as { password: string; armor: string };
  const context = await browser.newContext({ serviceWorkers: "block" });
  const page = await context.newPage();
  try {
    // A worker that passes the readiness probe (and claims a passing
    // self-test, which a real worker of this build always reports) and dies
    // on the first real request. An uncaught throw in a worker fires `error` on the page's
    // Worker object, which is the event the client handles.
    await page.route("**/crypto-worker.js", (route) =>
      route.fulfill({
        contentType: "application/javascript",
        body:
          'self.onmessage = (e) => { const r = e.data;' +
          ` if (r.op === "ping") { self.postMessage({ id: r.id, ok: true, op: "ping", build: ${JSON.stringify(WORKER_BUILD)}, selfTest: { ok: true, ran: ${JSON.stringify(ids)}, ms: 0 } }); return; }` +
          ' throw new Error("simulated worker crash"); };',
      })
    );
    await page.goto("/");
    await page.waitForTimeout(1_500); // let the probe be answered by the stub
    await attemptDecrypt(page, fixture.armor, fixture.password);

    await expect(
      visible(page.getByText(/background worker stopped/i)).first(),
      "the dead worker was not named"
    ).toBeVisible({ timeout: 30_000 });
    await expect(page.getByText(WRONG_PASSWORD)).toHaveCount(0);
  } finally {
    await context.close();
  }
});

/**
 * A backup saved as text, chosen as a file on Decrypt.
 *
 * File mode handed every file to the reader as raw bytes. A .txt holding
 * `keym2:` armor does not start with the binary magic, so it fell through to
 * the headerless legacy path, ran a million PBKDF2 iterations and reported
 * "the password may be incorrect". The heir with a saved text backup, a
 * printed-and-retyped paper set or a shares file was told their password was
 * wrong.
 */
test.describe("a text-form backup chosen as a file", () => {
  const SECRET = "saved as a text file by someone who meant well";

  async function chooseOnDecrypt(page: Page, name: string, body: string) {
    await visible(page.getByRole("tab", { name: "Decrypt" })).click();
    await page.locator("#decrypt-file").setInputFiles({
      name,
      mimeType: "text/plain",
      buffer: Buffer.from(body, "utf8"),
    });
  }

  test("a .txt of keym2: armor opens with its password", async ({ page }) => {
    await page.goto("/");
    await useTextMode(page);
    await selectCrypto(page, "pbkdf2", "aes");
    const armored = await encryptText(page, SECRET, STRONG_PASSWORD);

    // A leading blank line and a BOM, the way a notes app saves it.
    await chooseOnDecrypt(page, "backup.txt", `﻿\n${armored}\n`);
    await visible(page.getByPlaceholder("Enter decryption password")).fill(STRONG_PASSWORD);
    // Verify-only would hide the plaintext; decrypt proper so the bytes can
    // be compared. A decrypted file is downloaded, so its body is read there.
    const download = page.waitForEvent("download", { timeout: 60_000 });
    await visible(page.getByRole("button", { name: /^Decrypt File$/i })).click();
    const file = await download;
    const path = await file.path();
    expect(readFileSync(path!, "utf8")).toBe(SECRET);
    await expect(page.getByText(/password may be incorrect/i)).toHaveCount(0);
  });

  test("a shares file is named as shares, not as a wrong password", async ({ page }) => {
    await page.goto("/");
    await chooseOnDecrypt(
      page,
      "shares.txt",
      "# strips 1 and 2\nKMSHARE2:05DZ-4EG3-07VX-TDNP\nKMSHARE2:05DZ-4EG3-095E-01FR\n"
    );
    await visible(page.getByPlaceholder("Enter decryption password")).fill(STRONG_PASSWORD);
    await visible(page.getByRole("button", { name: /^Decrypt File$/i })).click();
    await expect(page.getByText(/holds recovery shares, not an encrypted backup/i).first()).toBeVisible({
      timeout: 30_000,
    });
    await expect(page.getByText(/password may be incorrect/i)).toHaveCount(0);
  });
});
