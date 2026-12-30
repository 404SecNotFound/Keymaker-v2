import { test, expect, type Page } from "@playwright/test";
import itinerary from "../../src/components/encryptor/itinerary-sample.json";
import { readFileSync } from "node:fs";
import { visible, useTextMode, selectCrypto, encryptText, STRONG_PASSWORD } from "./helpers";

/**
 * Testing a backup must not destroy it (roadmap Section 06, part e).
 *
 * The Recovery tab's tests switch to the Decrypt tab, and a tab switch used
 * to reset the form, taking the receipt, the steps and, in Text mode, the
 * page's only copy of the container with it. Here the backup survives the
 * round trip, and a verify of this exact backup is recorded as evidence: a
 * recovery test, and a saved-copy check when the bytes came from a file.
 *
 * The negative case is in the same file: a verify that opens a *different*
 * backup is still a green verify on the Decrypt tab, and must count for
 * nothing here. That is what shows the match is on the bytes.
 */

const SECRET = "recovery-test synthetic secret, not a real one";
const step = (page: Page, id: string) => page.getByTestId("workflow-steps").locator(`li[data-step="${id}"]`);
const tab = (page: Page, name: string) => visible(page.getByRole("tab", { name, exact: true }));

async function seal(page: Page): Promise<string> {
  await page.goto("/");
  await useTextMode(page);
  await selectCrypto(page, "pbkdf2", "aes");
  return encryptText(page, SECRET, STRONG_PASSWORD);
}

async function verifyOnDecrypt(page: Page) {
  await visible(page.getByPlaceholder("Enter decryption password")).fill(STRONG_PASSWORD);
  const toggle = visible(page.getByLabel(/Verify only/i));
  if (!(await toggle.isChecked())) await toggle.click();
  await expect(toggle).toBeChecked();
  await visible(page.getByRole("button", { name: /^Verify (Text|File)$/i })).click();
  await expect(visible(page.getByTestId("verify-result"))).toContainText("The backup opens with this password", {
    timeout: 60_000,
  });
}

test("testing from the Recovery tab keeps the backup, and counts as a recovery test", async ({ page }) => {
  const armored = await seal(page);

  await tab(page, "Recovery").click();
  await expect(page.getByTestId("backup-health")).toContainText("0 of 1 tested");
  await visible(page.getByRole("button", { name: /Verify with password/ })).click();
  await expect(visible(page.getByPlaceholder("Enter text to decrypt"))).toHaveValue(armored);
  await verifyOnDecrypt(page);

  // The Recovery tab still describes the backup, now tested.
  await tab(page, "Recovery").click();
  await expect(page.getByText(/No newly created backup/)).toHaveCount(0);
  await expect(visible(page.getByTestId("recovery-test"))).toContainText(/Verified with the password at \d{1,2}[:.]\d{2}/);
  await expect(page.getByTestId("backup-health")).toContainText("1 of 1 tested");
  await expect(page.getByTestId("backup-health")).toContainText("Check the saved file first");
  await expect(page.getByTestId("plan-spare-1")).toHaveCount(0);
  // The Decrypt tab's text box holds the pasted container; that is not a
  // change to the Encrypt form (Section 06g, found in the screenshots).
  await expect(page.getByTestId("recovery-stale"), "the Decrypt side's input read as a change").toHaveCount(0);

  // And the Encrypt tab has it back as it was: receipt, container, steps.
  await tab(page, "Encrypt").click();
  await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible();
  await expect(page.getByTestId("receipt-stale"), "a tab switch read as a change to the form").toHaveCount(0);
  await expect(visible(page.locator("#output-text"))).toHaveValue(armored);
  await expect(step(page, "create")).toHaveAttribute("data-state", "done");
  await expect(step(page, "recovery")).toHaveAttribute("data-state", "done");
  // The page pasted its own copy, so nothing says a saved copy was checked.
  await expect(step(page, "saved-copy")).not.toHaveAttribute("data-state", "done");
});

test("verifying the downloaded file checks the saved copy", async ({ page }) => {
  await seal(page);
  const download = page.waitForEvent("download");
  await visible(page.getByRole("button", { name: /Download \.keym/ })).click();
  const saved = readFileSync((await (await download).path())!);

  await tab(page, "Decrypt").click();
  await page.locator("#decrypt-file").setInputFiles({ name: "backup.keym", mimeType: "application/octet-stream", buffer: saved });
  await verifyOnDecrypt(page);
  // File mode on the Decrypt tab, for a Text-mode backup: neither the input
  // type nor the loaded file is a change to the Encrypt form.
  await tab(page, "Recovery").click();
  await expect(page.getByTestId("recovery-stale"), "the Decrypt side's input read as a change").toHaveCount(0);

  await tab(page, "Encrypt").click();
  await expect(step(page, "saved-copy")).toHaveAttribute("data-state", "done");
  await expect(page.getByTestId("workflow-step-detail")).not.toContainText("Saved copy.");
  await expect(step(page, "recovery")).toHaveAttribute("data-state", "done");
  await tab(page, "Recovery").click();
  await expect(visible(page.getByTestId("recovery-saved-copy"))).toContainText("matched this backup byte for byte");
});

test("a verify of a different backup counts for nothing", async ({ page }) => {
  const earlier = await seal(page);
  // A second backup replaces the first; the first is now someone else's.
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(`${SECRET} (second)`);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();
  await expect(visible(page.locator("#output-text"))).not.toHaveValue(earlier, { timeout: 60_000 });
  await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible();

  await tab(page, "Decrypt").click();
  await useTextMode(page);
  await visible(page.getByPlaceholder("Enter text to decrypt")).fill(earlier);
  await verifyOnDecrypt(page);

  await tab(page, "Encrypt").click();
  await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible();
  await expect(step(page, "recovery")).not.toHaveAttribute("data-state", "done");
  await tab(page, "Recovery").click();
  await expect(visible(page.getByTestId("recovery-test"))).toHaveText("Not tested yet in this session");
  await expect(page.getByTestId("backup-health")).toContainText("0 of 1 tested");
  await expect(page.getByTestId("plan-spare-1")).toHaveCount(0);
});

test("a wipe still takes the backup", async ({ page }) => {
  await seal(page);
  await tab(page, "Decrypt").click();
  await tab(page, "Encrypt").click();
  await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible();
  await visible(page.getByRole("button", { name: /Wipe now/ })).click();
  await expect(page.getByTestId("seal-receipt")).toHaveCount(0);
  await tab(page, "Recovery").click();
  await expect(visible(page.getByText(/No newly created backup/))).toBeVisible();
  await expect(page.getByTestId("backup-health")).toHaveCount(0);
});

test("the Recovery tab sets its sentences in the body face and its data in monospace", async ({ page }) => {
  // Usability finding S6: whole sentences in the monospace data face read slowly.
  await seal(page);
  await tab(page, "Recovery").click();
  const font = (testId: string) =>
    visible(page.getByTestId(testId)).evaluate((el) => getComputedStyle(el).fontFamily);
  const shares = await visible(page.locator(".km-recovery-facts dd").first()).evaluate(
    (el) => getComputedStyle(el).fontFamily
  );
  const body = await visible(page.getByText(/Verification checks whether your backup opens/)).evaluate(
    (el) => getComputedStyle(el).fontFamily
  );
  expect(await font("recovery-saved-copy"), "the saved-copy sentence is not in the body face").toBe(body);
  expect(await font("recovery-test"), "the recovery-test sentence is not in the body face").toBe(body);
  expect(shares, "the shares value lost its monospace").not.toBe(body);
});

for (const combined of [false, true]) {
  test(`loss scenarios follow the original 2-of-3 policy (combined=${combined})`, async ({page}) => {
    await page.goto("/");
    await useTextMode(page);
    await selectCrypto(page,"pbkdf2","aes");
    const toggle = (name:string) => visible(page.getByRole("switch",{name,exact:true}));
    await toggle("Recovery shares").press("Space");
    const joint = toggle("The strips need the password too");
    if (combined) await joint.press("Space");
    await visible(page.getByPlaceholder("Enter text to encrypt")).fill(SECRET);
    await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
    await visible(page.getByRole("button",{name:/^Encrypt Text$/i})).click();
    await page.getByRole("button",{name:"I have saved these shares"}).click({timeout:60000});
    // Change the form without creating a new backup.
    await joint.press("Space");
    await tab(page,"Recovery").click();
    const health = page.getByTestId("backup-health");
    await health.locator("summary").click();
    const missing = health.getByLabel("Missing shares");
    const password = health.getByLabel("I forgot the password");
    const result = health.getByTestId("loss-result");
    await missing.selectOption("1");
    await expect(result).toContainText("2-of-3 recovery shares");
    await password.check();
    await expect(result).toContainText(combined ? "No way in" : "Possible ways in");
    await missing.selectOption("2");
    await expect(result).toContainText("No way in");
    await password.uncheck();
    await expect(result).toContainText(combined ? "No way in" : "Possible ways in");
    await expect(health).toContainText(combined ? "0 of 1 tested" : "0 of 2 tested");
    await expect(page.getByTestId("recovery-test")).toHaveText("Not tested yet in this session");
  });
}

test("a text wrapper proves access but only an exact binary copy enables spare checks", async ({page}) => {
  const armored = await seal(page);
  const download = page.waitForEvent("download");
  await visible(page.getByRole("button", {name:/Download \.keym/})).click();
  const binary = readFileSync((await (await download).path())!);

  // Deliberately give the wrapper a binary-looking name. The bytes decide.
  await tab(page,"Decrypt").click();
  await page.locator("#decrypt-file").setInputFiles({
    name:"backup.keym", mimeType:"application/octet-stream", buffer:Buffer.from("\uFEFF\n" + armored + "\n"),
  });
  await verifyOnDecrypt(page);
  const verdict = await visible(page.getByTestId("verify-result")).innerText();
  expect(verdict).not.toContain("This file matches");
  expect(verdict).toContain("binary .keym");
  await tab(page,"Recovery").click();
  await expect(page.getByTestId("backup-health")).toContainText("1 of 1 tested");
  await expect(page.getByTestId("backup-health")).toContainText("Check the saved file first");
  await expect(page.getByTestId("plan-spare-1")).toHaveCount(0);
  await expect(page.getByTestId("recovery-saved-copy")).not.toContainText("byte for byte");

  await tab(page,"Decrypt").click();
  await page.locator("#decrypt-file").setInputFiles({name:"renamed.bin", mimeType:"application/octet-stream", buffer:binary});
  await verifyOnDecrypt(page);
  await tab(page,"Recovery").click();
  await expect(page.getByTestId("recovery-saved-copy")).toContainText("byte for byte");
  await page.getByTestId("plan-spare-1").setInputFiles({name:"copy.keym", mimeType:"application/octet-stream", buffer:binary});
  await expect(page.getByTestId("backup-health")).toContainText("1 of 2 matched");
});

test("restoring the public practice file leaves a separate backup and its evidence alone", async ({ page }) => {
  const armored = await seal(page);
  await tab(page, "Recovery").click();
  const health = page.getByTestId("backup-health");
  await expect(health).toContainText("0 of 1 tested");
  const before = await health.innerText();
  const practice = visible(page.getByTestId("device-rehearsal"));
  await practice.getByTestId("practice-file").setInputFiles({
    name: "practice.keym", mimeType: "application/octet-stream", buffer: Buffer.from(itinerary.original, "hex"),
  });
  await practice.getByRole("button", { name: "Restore sample" }).click();
  await expect(practice.getByTestId("practice-status")).toHaveAttribute("data-phase", "restored");
  await expect(health).toHaveText(before, { useInnerText: true });
  await tab(page, "Encrypt").click();
  await expect(visible(page.locator("#output-text"))).toHaveValue(armored);
});
