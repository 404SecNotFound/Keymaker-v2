import { test, expect, type Page } from "@playwright/test";
import { appReady, visible, STRONG_PASSWORD } from "./helpers";

/**
 * Roadmap 4.5, the inheritance plan.
 *
 * The plan adds no capability: it is guidance that turns on recovery shares and
 * points at controls already on the encrypt form. So these tests assert *page
 * state* the plan is supposed to produce: the switch that came on, the numbers
 * the warning names, the shares the encrypt actually issued, never merely that
 * a panel appeared. A plan that rendered its prose and wired nothing would pass
 * any test that stopped at "it is visible".
 *
 * Each test carries its own negative control:
 *   - the plan is absent until it is opened (the panel is not furniture);
 *   - the warning names the live k of n, so a hardcoded string fails once the
 *     count changes;
 *   - a tab switch ends it, so a flag that never cleared fails;
 *   - encrypting issues the shares, so a plan that did not turn them on fails.
 */

const plan = (page: Page) => page.getByTestId("inheritance-plan");
const sharesSwitch = (page: Page) =>
  visible(page.getByRole("switch", { name: "Recovery shares" }));

/**
 * Open the plan through its button, and wait until the panel is actually on the
 * page.
 *
 * `openInheritance` only ever sets the panel open (it never toggles), so this is
 * idempotent. Playwright's `.click()` waits for the button to be actionable but
 * not for React to have attached its handler, and on WebKit under CI the click
 * can land in that window and be lost — nothing opens, and a later query for a
 * child of the panel times out as "element not found". That is a hydration race
 * in the test, not a product fault: the same button, once handled, works. Retry
 * the click until the plan mounts so every test below asserts on an opened plan
 * rather than on a click that never registered.
 */
async function openPlan(page: Page) {
  await expect(async () => {
    await page.getByTestId("inheritance-open").click();
    await expect(plan(page)).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 30_000 });
}

test.beforeEach(async ({ page }) => {
  await page.goto("/");
});

test("the plan is not on the page until it is opened, and opening it turns shares on", async ({ page }) => {
  // Negative control for everything below: nothing inheritance-shaped is on a
  // clean page. A panel that rendered unconditionally would fail here.
  await expect(plan(page)).toBeHidden();

  await openPlan(page);

  await expect(plan(page)).toBeVisible();
  // The point of the plan: it configured the form. Recovery shares are on, and
  // Advanced, where their controls live, is open.
  await expect(sharesSwitch(page)).toBeChecked();
  await expect(
    visible(page.getByRole("button", { name: /^Advanced/ }))
  ).toHaveAttribute("aria-expanded", "true");
});

test("the warning names the live k of n, not a fixed string", async ({ page }) => {
  await openPlan(page);

  const warning = page.getByTestId("inheritance-warning");
  await expect(warning).toContainText("any 2 of the 3 shares");
  await expect(warning).toContainText("as sensitive as the password itself");

  // Change the count on the form the plan pointed at. If the warning's number
  // were a literal, it would still read "3": the control that catches a plan
  // describing a share set the user is no longer making.
  await visible(page.locator("#shamir-count")).fill("4");
  await expect(warning).toContainText("any 2 of the 4 shares");
});

test("the command bar reaches the plan (reach, not a second capability)", async ({ page }) => {
  await appReady(page);
  await page.keyboard.press("Control+k");
  await expect(page.getByRole("dialog", { name: "Command menu" })).toBeVisible();
  const filter = page.getByRole("combobox", { name: "Filter commands" });
  await filter.fill("inherit");
  // Enter runs the active option. Check the choice announced to keyboard
  // users before committing it, including on a cold WebKit start.
  await expect(filter).toHaveValue("inherit");
  await expect(filter).toHaveAttribute("aria-activedescendant", "command-bar-option-inheritance");
  await expect(page.getByRole("option", { name: "Set up an inheritance", selected: true })).toBeVisible();
  await page.keyboard.press("Enter");

  await expect(plan(page)).toBeVisible();
  await expect(sharesSwitch(page)).toBeChecked();
});

test("a tab switch ends the plan", async ({ page }) => {
  await openPlan(page);
  await expect(plan(page)).toBeVisible();

  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  await visible(page.getByRole("tab", { name: "Encrypt" })).click();

  // The plan belonged to a deliberate encrypt-and-hand-on session; a tab click
  // ends it the same way it resets the form. A flag that outlived the reset
  // would leave the panel up here.
  await expect(plan(page)).toBeHidden();
});

test("dismissing hides the guidance but keeps the shares configured", async ({ page }) => {
  await openPlan(page);
  await expect(sharesSwitch(page)).toBeChecked();

  await page.getByRole("button", { name: "Hide the inheritance plan" }).click();

  await expect(plan(page)).toBeHidden();
  // Dismiss hides the instructions; it does not undo a choice the user has made.
  // The shares the plan turned on stay on.
  await expect(sharesSwitch(page)).toBeChecked();
});

test("following the plan, encrypting issues the heir's shares", async ({ page }) => {
  await openPlan(page);
  await expect(sharesSwitch(page)).toBeChecked();

  // No click on Text: the plan opens on the input its paper-vault step needs.
  // It used to leave the form on File, where that step could not be followed.
  await expect(
    visible(page.getByPlaceholder("Enter text to encrypt")),
    "the plan opened on File mode, where the paper vault it asks for is unavailable"
  ).toBeVisible();
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(
    "the vault code is 4417 and the will is with Naz"
  );
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();

  // The composition proof: the plan turned on a 2-of-3 set, so a real encrypt
  // produces the issued-shares dialog with three shares. A plan that only
  // rendered guidance would land on an ordinary container and no dialog.
  const dialog = page.getByRole("dialog", { name: /Save these 3 shares now/ });
  await expect(dialog).toBeVisible({ timeout: 90_000 });
  await expect(dialog.getByText(/^KMSHARE2:/).first()).toBeVisible();
  await expect(dialog.getByText(/^KMSHARE2:/)).toHaveCount(3);
});

/**
 * Roadmap 9.1. The warning follows "The strips need the password too".
 *
 * It used to read threshold and count and nothing else, so with the strips set
 * to need the password it still told the owner that any k shares open the
 * backup on their own: the opposite of what the worker writes, on the one
 * panel where someone decides how their heirs will get in. The control is the
 * toggle itself: the sentence must change when it goes on and change back
 * when it goes off, so a warning that ignored it fails either way.
 */
test("the warning follows whether the strips need the password too", async ({ page }) => {
  await openPlan(page);
  const warning = page.getByTestId("inheritance-warning");
  await expect(warning).toContainText("any 2 of the 3 shares open this backup on their own");

  const needsPassword = visible(page.locator("#shares-need-password"));
  await needsPassword.click();
  await expect(needsPassword).toHaveAttribute("aria-checked", "true");

  await expect(warning, "the plan still says the shares open the backup without the password").not.toContainText(
    "on their own"
  );
  await expect(warning).toContainText("only together with the password");
  await expect(warning).toContainText("any 2 of the 3 shares and the password");

  // The numbers still follow the form under this setting too.
  await visible(page.locator("#shamir-count")).fill("4");
  await expect(warning).toContainText("any 2 of the 4 shares and the password");

  // The form's own explanation of recovery shares follows the same setting.
  await visible(page.getByRole("button", { name: "What are recovery shares?" })).focus();
  const tip = page.getByRole("tooltip");
  await expect(tip, "the tooltip still says the shares open it without the password").toContainText(
    "only together with the password"
  );
  await expect(tip).not.toContainText("without the password");
  await page.keyboard.press("Escape");

  await needsPassword.click();
  await expect(needsPassword).toHaveAttribute("aria-checked", "false");
  await expect(warning).toContainText("any 2 of the 4 shares open this backup on their own");
});

test("turning recovery shares off leaves no share instructions behind", async ({ page }) => {
  await openPlan(page);
  const warning = page.getByTestId("inheritance-warning");
  await expect(warning).toContainText("any 2 of the 3 shares");

  await sharesSwitch(page).click();
  await expect(sharesSwitch(page)).not.toBeChecked();

  // The panel is still up (switching shares off is not a dismissal), and it no
  // longer describes a share set the form will not issue.
  await expect(plan(page)).toBeVisible();
  await expect(warning).not.toContainText("any 2 of the 3 shares");
  await expect(warning).toContainText("Recovery shares are off");
  await expect(plan(page)).not.toContainText("Recovery shares are turned on");
});
