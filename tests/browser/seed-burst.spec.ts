import { test, expect, type Locator, type Page } from "@playwright/test";
import { visible, useTextMode, encryptText, STRONG_PASSWORD } from "./helpers";

/**
 * A keystroke the browser delivered must reach the cell, however fast the
 * ones around it arrive.
 *
 * The grid used to reset its highlight, its "moved with the arrow keys" flag
 * and its dismissed flag in an effect that ran after every keystroke. React
 * could not tell the three writes changed nothing, so each keystroke left a
 * low-priority re-render queued behind its own. React counts commits that
 * leave work queued and throws "Maximum update depth exceeded" at 50, and the
 * count only falls back to zero when the queue gets a turn to drain. Typed
 * with a gap between keys the queue always did. Typed with none, the count
 * climbed, and the 51st keystroke's state update threw inside its own change
 * handler: the browser had already put the letter in the box, React put the
 * old value back, and a word one letter short was one letter from being
 * another word on the list.
 *
 * A harness reproduces that only by luck of timing, about one phrase in a
 * hundred at no delay between keys, so this test takes the luck out. It sends
 * every keystroke of a 24-word phrase from one task, which gives the queue no
 * turn at all between them. That is faster than any hand, and not the point:
 * what it proves is that no keystroke leaves work queued, so the count has
 * nothing to climb on, whatever the typing speed and whatever the device.
 *
 * The Decrypt tab's text box failed the same way by a different write, and has
 * its own test below.
 *
 * The words are the first 24 of the list in order, which is not a phrase and
 * has nothing to do with a wallet. Each is typed in full, so what is checked
 * is that every letter arrived, not how completion treats a fragment.
 */

const WORDS = (
  "abandon ability able about above absent absorb abstract absurd abuse access accident " +
  "account accuse achieve acid acoustic acquire across act action actor actress actual"
).split(" ");

const cell = (page: Page, n: number) =>
  visible(page.getByRole("combobox", { name: `Word ${n}`, exact: true }));

async function enterSeedMode(page: Page) {
  await page.goto("/");
  await visible(page.getByRole("button", { name: "Seed phrase", exact: true })).click();
  await expect(visible(page.getByTestId("seed-grid"))).toBeVisible();
  await expect(page.getByTestId("seed-grid-status")).not.toContainText("Loading the word list");
}

/**
 * What a burst came back with. `verified` is how many keystrokes had their
 * result compared against what the box should hold; `lost` is every one where
 * it held something else, with what it held.
 */
type Burst = {
  verified: number;
  lost: { at: number; expected: string; got: string }[];
  rejections: string[];
};

/**
 * Send keystrokes into whichever box has focus, all from one task, and check
 * the box after each one.
 *
 * Checking afterwards is not enough. A lost letter in a word of five or more
 * is not necessarily visible at the end, because Space completes a word from
 * its first letters, and the final value of a box can look right when a
 * keystroke on the way to it was dropped. So the value is compared as it goes.
 *
 * `unhandledrejection` is collected here, inside the page, because a handler
 * that is async turns a throw into a rejected promise rather than an error
 * thrown from the event. The Decrypt tab's text box is such a handler. Collecting
 * them in the page means the test does not depend on how a given browser or
 * Playwright version reports an unhandled rejection.
 *
 * The rejection event fires after the task that caused it ends, so the page
 * waits a moment before reporting.
 */
async function burst(
  page: Page,
  keys: { text: string; then?: "space" }[]
): Promise<Burst> {
  return page.evaluate(async (items) => {
    const rejections: string[] = [];
    const onRejection = (e: PromiseRejectionEvent) => {
      rejections.push(String(e.reason && (e.reason.message ?? e.reason)));
    };
    window.addEventListener("unhandledrejection", onRejection);

    // The setter on the prototype, not the element: React keeps its own on the
    // element to notice a change, and a script that went through it would be
    // read as no change at all. This is what the browser itself does.
    const setters = {
      INPUT: Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!,
      TEXTAREA: Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!,
    } as const;

    const lost: Burst["lost"] = [];
    let verified = 0;
    let at = 0;
    for (const item of items) {
      let expected = (document.activeElement as HTMLInputElement | null)?.value ?? "";
      for (const letter of item.text) {
        const el = document.activeElement as HTMLInputElement | HTMLTextAreaElement | null;
        if (!el || !(el.tagName in setters)) {
          lost.push({ at, expected: `a focused box for ${JSON.stringify(letter)}`, got: String(el?.tagName) });
          at++;
          continue;
        }
        expected += letter;
        setters[el.tagName as keyof typeof setters].call(el, el.value + letter);
        el.dispatchEvent(new Event("input", { bubbles: true }));
        verified++;
        // React puts the old value back when the handler throws, so this is
        // where a dropped keystroke shows, straight after it.
        if (el.value !== expected) {
          lost.push({ at, expected, got: el.value });
          expected = el.value;
        }
        at++;
      }
      if (item.then === "space") {
        document.activeElement!.dispatchEvent(
          new KeyboardEvent("keydown", { key: " ", bubbles: true, cancelable: true })
        );
        verified++;
        at++;
      }
    }

    await new Promise((resolve) => setTimeout(resolve, 250));
    window.removeEventListener("unhandledrejection", onRejection);
    return { verified, lost, rejections };
  }, keys);
}

test("every keystroke of a 24-word phrase sent with no idle time between them is applied", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));

  await enterSeedMode(page);
  await page.getByRole("button", { name: "24", exact: true }).click();
  await cell(page, 1).click();

  const result = await burst(
    page,
    WORDS.map((text) => ({ text, then: "space" as const }))
  );

  // Every letter and every Space was dispatched into a text input and
  // compared. A keystroke with focus anywhere else is recorded in `lost` and
  // not counted here, so this pins the number of dispatches that landed.
  expect(result.verified, "keystrokes sent and checked").toBe(
    WORDS.reduce((n, w) => n + w.length + 1, 0)
  );
  expect.soft(result.lost, "a box held something other than what had been typed into it").toEqual([]);
  expect.soft(result.rejections, "nothing thrown from inside an async handler").toEqual([]);
  expect.soft(errors, "no error thrown from inside a keystroke").toEqual([]);
  for (const [i, word] of WORDS.entries()) {
    // Everything was applied in one task, so there is nothing to wait for.
    await expect.soft(cell(page, i + 1), `word ${i + 1}`).toHaveValue(word, { timeout: 1_000 });
  }
});

/**
 * The Decrypt tab's text box, which is not the grid and failed the same way.
 *
 * Its effect that reads the pasted container's header cleared the result at
 * its end, before any await, so for any text that is not a container it wrote
 * null over null on every keystroke, and each write left a re-render queued.
 * Its change handler is async, so the 51st throw was a rejected promise rather
 * than an error thrown from the event, and the letter was lost. The rejections
 * are collected in the page, so this does not depend on how a given browser or
 * Playwright version reports them.
 *
 * Three hundred characters is above the 50 React allows by a wide margin, and
 * they are not a container, which is the case that wrote null over null.
 */
const NOT_A_CONTAINER = (
  WORDS.join(" ") + " " + WORDS.slice().reverse().join(" ") + " " + WORDS.join(" ")
).slice(0, 300);

test("every character of a 300-character paste-speed burst into the Decrypt box is applied", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));

  await page.goto("/");
  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  await useTextMode(page);
  const field = visible(page.getByPlaceholder("Enter text to decrypt"));
  await field.click();

  expect(NOT_A_CONTAINER).toHaveLength(300);
  const result = await burst(page, [{ text: NOT_A_CONTAINER }]);

  await expectBurstApplied(result, errors, field);
});

/**
 * The same burst, from the state the first one never reaches: a container was
 * loaded into the box, so the peek holds bytes, and then the box was cleared.
 * Clearing is the one write of null that must go through; after it the peek is
 * null again, and the burst's 300 null-over-null writes must not queue a
 * re-render each. A guard that skipped the write but never recorded that the
 * peek had been cleared would pass the test above, which never loads anything,
 * and lose characters here.
 */
test("every character of a 300-character burst is applied after a container was loaded into the Decrypt box and cleared", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));

  await page.goto("/");
  await useTextMode(page);
  const armored = await encryptText(page, "abandon ability able about", STRONG_PASSWORD);

  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  await useTextMode(page);
  const field = visible(page.getByPlaceholder("Enter text to decrypt"));
  const rows = page.getByTestId("inspector-slot-row");

  // Loaded: the pane shows it, so the peek really held bytes.
  await field.fill(armored);
  await expect(rows).toHaveCount(1);

  // Cleared: the pane empties, so the peek really went back to null.
  await field.fill("");
  await expect(rows).toHaveCount(0);
  await field.click();

  const result = await burst(page, [{ text: NOT_A_CONTAINER }]);
  await expectBurstApplied(result, errors, field);
});

async function expectBurstApplied(
  result: Burst,
  errors: string[],
  field: Locator
) {
  expect(result.verified, "keystrokes sent and checked").toBe(300);
  expect.soft(result.lost, "the box held something other than what had been typed into it").toEqual([]);
  expect.soft(result.rejections, "nothing thrown from inside an async handler").toEqual([]);
  expect.soft(errors, "no error thrown from inside a keystroke").toEqual([]);
  await expect.soft(field).toHaveValue(NOT_A_CONTAINER, { timeout: 1_000 });
}

/**
 * Not writing null over null must not leave a real result behind. Loading a
 * container fills the pane; replacing it with text that is not one has to
 * empty it again, which is the one write the fix above still makes.
 */
test("the container pane empties again when the Decrypt box stops holding a container", async ({ page }) => {
  await page.goto("/");
  await useTextMode(page);
  const armored = await encryptText(page, "abandon ability able about", STRONG_PASSWORD);

  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  await useTextMode(page);
  const field = visible(page.getByPlaceholder("Enter text to decrypt"));
  const rows = page.getByTestId("inspector-slot-row");

  await field.fill(armored);
  const map = page.getByTestId("inspector-byte-map");
  await expect(rows).toHaveCount(1);
  await expect(map).toHaveCount(1);

  await field.fill("this is not a container");
  await expect(rows).toHaveCount(0);
  await expect(map).toHaveCount(0);

  // And it fills again, so the guard is not stuck on "already empty".
  await field.fill(armored);
  await expect(rows).toHaveCount(1);
  await expect(map).toHaveCount(1);
});
