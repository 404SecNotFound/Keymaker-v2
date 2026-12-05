import { test, expect, type Page } from "@playwright/test";
import { armorKeym2, dearmorKeym2, keym2SlotTableOffset } from "../../src/lib/keym-v2";
import { visible, useTextMode, selectCrypto, encryptText, STRONG_PASSWORD } from "./helpers";

/**
 * A device that cannot allocate the memory Argon2id asks for says so
 * (finding S-08, FORMAT-V2-DESIGN.md §6.2), in the real page, through the real
 * worker and the real hash-wasm.
 *
 * The browser is launched with V8's `--wasm-max-mem-pages=1000`, which caps one
 * WebAssembly memory at 62.5 MiB: a 19 MiB derivation runs, a 256 MiB one fails
 * the way it does on a phone. Chromium only, because the flag is V8's; the other
 * engines would simply allocate the memory and the test would have nothing to
 * observe.
 *
 *  - Writing: a backup made at 256 MiB says that no backup was made and to lower
 *    the Memory setting, not "Processing failed", and the Result box stays empty;
 *    the same page then makes one at 19 MiB, so the limit is what was measured.
 *  - Reading: a backup that declares 256 MiB says what was entered could not be
 *    fully checked on this device, and not that the password may be incorrect.
 *    The container is made by the page at 19 MiB and its slot's `memory_kib` is
 *    rewritten here, which is the whole of what the failure depends on.
 *
 * Written, not run, in the session that added it: the build and the browser
 * suite were not run there.
 */

const localChromium = !process.env.CI ? process.env.KEYMAKER_BROWSER_PATH : undefined;
test.use({
  launchOptions: {
    args: ["--js-flags=--wasm-max-mem-pages=1000"],
    // Restated: a test-level `launchOptions` must not drop the project's.
    ...(localChromium ? { executablePath: localChromium } : {}),
  },
});

const SECRET = "A secret the device could not try.";

async function setMemory(page: Page, mib: number) {
  await selectCrypto(page, "argon2id", "aes");
  await visible(page.getByLabel("Argon2id memory")).fill(String(mib));
}

test("making a backup the device cannot run says nothing was made, and a smaller one works", async ({ page, browserName }) => {
  test.skip(browserName !== "chromium", "--js-flags is V8's");
  await page.goto("/");
  await useTextMode(page);
  await setMemory(page, 256);

  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(SECRET);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();

  const failure = page.getByRole("alert").filter({ hasText: /MiB of memory/ });
  await expect(failure).toBeVisible({ timeout: 90_000 });
  await expect(failure).toContainText("256 MiB");
  await expect(failure).toContainText("no backup was made");
  await expect(failure).toContainText("Lower the Memory setting");
  await expect(failure).not.toContainText(/Processing failed|Encryption failed|fully checked/);
  const output = await page.evaluate(
    () => (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value ?? ""
  );
  expect(output, "nothing was put in the Result box").toBe("");

  // Same page, a setting the cap allows: the limit is what failed, not the page.
  await visible(page.getByLabel("Argon2id memory")).fill("19");
  const container = await encryptText(page, SECRET, STRONG_PASSWORD);
  expect(container.startsWith("keym2:")).toBe(true);
});

test("opening a backup that declares more memory than the device has does not say the password is wrong", async ({
  page,
  browserName,
}) => {
  test.skip(browserName !== "chromium", "--js-flags is V8's");
  await page.goto("/");
  await useTextMode(page);
  await setMemory(page, 19);
  const armored = await encryptText(page, SECRET, STRONG_PASSWORD);

  // The same container with slot 0 declaring 256 MiB. memory_kib is the u32 at
  // offset 42 of the slot; the wrap will not open under it either way, which is
  // the point: the derivation is what fails first.
  const bytes = dearmorKeym2(armored);
  const slot0 = keym2SlotTableOffset(bytes[4]!);
  new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).setUint32(slot0 + 42, 256 * 1024, false);
  const declared256 = armorKeym2(bytes);

  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  await useTextMode(page);
  await visible(page.getByPlaceholder("Enter text to decrypt")).fill(declared256);
  await visible(page.getByPlaceholder("Enter decryption password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Decrypt Text$/i })).click();

  const failure = page.getByRole("alert").filter({ hasText: /MiB of memory/ });
  await expect(failure).toBeVisible({ timeout: 90_000 });
  await expect(failure).toContainText("256 MiB");
  await expect(failure).toContainText("could not be fully checked");
  await expect(failure).not.toContainText(/may be incorrect|corrupted|Decryption failed|not tested/);
});
