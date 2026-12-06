import { test, expect, type Page } from "@playwright/test";
import { visible } from "./helpers";

/**
 * The completion list must never stand between a pointer and the cell it is
 * aimed at.
 *
 * It used to be drawn over the cells beneath the one being typed in. A click
 * or tap meant for one of those cells landed on a suggestion instead: the
 * suggestion was taken, the cell the person aimed at was never focused, and
 * every word still read as "on the list", so a valid phrase became one the
 * checksum rejects with nothing but "one of them is probably wrong" to say so.
 *
 * Two words are used, both arbitrary list words and nothing to do with a
 * wallet. "cat" is complete and also the start of catalog, catch, category and
 * cattle. "ca" is half-written, and the list offers eight words under it.
 */

const cell = (n: number) => `#seed-word-${n}`;

async function enterSeedMode(page: Page) {
  await page.goto("/");
  await visible(page.getByRole("button", { name: "Seed phrase", exact: true })).click();
  await expect(visible(page.getByTestId("seed-grid"))).toBeVisible();
  await expect(page.getByTestId("seed-grid-status")).not.toContainText("Loading the word list");
}

const LAYOUTS = [
  // Two columns: cell n+2 sits directly under cell n.
  { name: "phone width, two columns", width: 360, targets: [3, 5, 7] },
  // Four columns: cell n+4 sits directly under cell n.
  { name: "desktop width, four columns", width: 1280, targets: [5, 9] },
] as const;

const WORDS = [
  { word: "cat", what: "a complete word that starts others" },
  { word: "ca", what: "a half-written word" },
] as const;

type Pointer = "mouse" | "touch";

async function aimAtCells(page: Page, layout: (typeof LAYOUTS)[number], word: string, pointer: Pointer) {
  await page.setViewportSize({ width: layout.width, height: 1400 });
  await enterSeedMode(page);

  for (const target of layout.targets) {
    // Leave nothing behind from the previous round.
    for (let n = 1; n <= 12; n++) await page.locator(cell(n)).fill("");

    await page.locator(cell(1)).fill(word);
    await page.evaluate(() =>
      document.querySelector('[data-testid="seed-grid"]')!.scrollIntoView({ block: "start" })
    );
    const box = await page.locator(cell(target)).boundingBox();
    expect(box, `cell ${target} is on screen`).not.toBeNull();
    const x = box!.x + box!.width / 2;
    const y = box!.y + box!.height / 2;
    if (pointer === "touch") await page.touchscreen.tap(x, y);
    else await page.mouse.click(x, y);

    // Soft, so one run reports both halves: the tap that was swallowed and
    // the word that was replaced.
    const focused = await page.evaluate(() => document.activeElement?.id);
    expect.soft(focused, `a ${pointer} on cell ${target} focuses cell ${target}`).toBe(`seed-word-${target}`);
    await expect
      .soft(page.locator(cell(1)), `a ${pointer} on cell ${target} leaves word 1 alone`)
      .toHaveValue(word);
    for (let n = 2; n <= 12; n++) {
      await expect.soft(page.locator(cell(n)), `cell ${n} stays empty`).toHaveValue("");
    }
  }
}

for (const layout of LAYOUTS) {
  for (const { word, what } of WORDS) {
    test(`a click aimed at a cell under the list reaches that cell: ${what}, ${layout.name}`, async ({ page }) => {
      await aimAtCells(page, layout, word, "mouse");
    });
  }
}

test.describe("touch", () => {
  test.use({ hasTouch: true });
  for (const layout of LAYOUTS) {
    for (const { word, what } of WORDS) {
      test(`a tap aimed at a cell under the list reaches that cell: ${what}, ${layout.name}`, async ({ page }) => {
        await aimAtCells(page, layout, word, "touch");
      });
    }
  }
});

test("a complete word is offered no list, a half-written one is", async ({ page }) => {
  await enterSeedMode(page);
  const list = page.getByRole("listbox", { name: "Completions for word 1" });

  await page.locator(cell(1)).fill("ca");
  await expect(list).toBeVisible();
  await expect(list.getByRole("option")).toHaveCount(8);

  await page.locator(cell(1)).fill("cat");
  await expect(page.locator(cell(1))).toHaveValue("cat");
  await expect(list).toHaveCount(0);
  await expect(page.locator(cell(1))).toHaveAttribute("aria-expanded", "false");

  // One more letter is a different word, and the list is back.
  await page.locator(cell(1)).fill("cata");
  await expect(list.getByRole("option")).toHaveText(["catalog"]);
});

test("the list sits beside the grid, not over any cell", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 1400 });
  await enterSeedMode(page);
  await page.locator(cell(1)).fill("ca");
  const list = page.getByRole("listbox", { name: "Completions for word 1" });
  await expect(list).toBeVisible();
  const overlap = await page.evaluate(() => {
    const l = document.querySelector('[role="listbox"]')!.getBoundingClientRect();
    return Array.from(document.querySelectorAll('[data-testid="seed-grid"] input')).filter((el) => {
      const r = el.getBoundingClientRect();
      return r.left < l.right && r.right > l.left && r.top < l.bottom && r.bottom > l.top;
    }).length;
  });
  expect(overlap).toBe(0);
});
