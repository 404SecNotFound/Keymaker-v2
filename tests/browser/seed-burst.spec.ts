import { test, expect, type Page } from "@playwright/test";
import { visible } from "./helpers";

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

test("every keystroke of a 24-word phrase sent with no idle time between them is applied", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));

  await enterSeedMode(page);
  await page.getByRole("button", { name: "24", exact: true }).click();
  await cell(page, 1).click();

  const keystrokes = await page.evaluate((words) => {
    // The setter on the prototype, not the element: React keeps its own on the
    // element to notice a change, and a script that went through it would be
    // read as no change at all. This is what the browser itself does.
    const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
    let sent = 0;
    for (const word of words) {
      for (const letter of word) {
        const el = document.activeElement as HTMLInputElement;
        set.call(el, el.value + letter);
        el.dispatchEvent(new Event("input", { bubbles: true }));
        sent++;
      }
      document.activeElement!.dispatchEvent(
        new KeyboardEvent("keydown", { key: " ", bubbles: true, cancelable: true })
      );
      sent++;
    }
    return sent;
  }, WORDS);

  // Well past the 50 React allows, or the test is not testing what it says.
  expect(keystrokes).toBeGreaterThan(100);
  expect.soft(errors, "no error thrown from inside a keystroke").toEqual([]);
  for (const [i, word] of WORDS.entries()) {
    // Everything was applied in one task, so there is nothing to wait for.
    await expect.soft(cell(page, i + 1), `word ${i + 1}`).toHaveValue(word, { timeout: 1_000 });
  }
});
