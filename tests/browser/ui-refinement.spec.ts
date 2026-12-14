import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { STRONG_PASSWORD, visible, useTextMode, encryptText, appReady } from "./helpers";

/*
 * Regression checks for the UI refinement rounds recorded in
 * UI_EVOLUTION_LOG.md. Each test names the round that introduced it.
 */

/*
 * `goto` resolves on `load`, before React has hydrated. A click or key press
 * in that window meets server-rendered HTML with no handlers, which made these
 * tests flaky under load (rounds 1 and 14 each failed once in a parallel run).
 * React stamps `__reactProps$…` on every node it hydrates; wait for it on a
 * footer control, then two frames so passive effects (the input-modality
 * listener) have run.
 */
test.beforeEach(async ({ page }) => {
  await page.goto("/");
  // Hydration can finish while the startup check still makes the app inert.
  // Scripted focus, keyboard input and file selection need the interactive form.
  await appReady(page);
  await page.waitForFunction(() => {
    const el = document.querySelector("footer button");
    return !!el && Object.keys(el).some(k => k.startsWith("__reactProps$"));
  });
  await page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(null)))));
});

// macOS WebKit uses Option+Tab to include buttons, links and sliders in
// sequential navigation. Plain Tab alone skips most controls by default.
const fullTab = (browserName: string) =>
  browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";

const ringOf = (page: Page) => page.evaluate(() => {
  const el = document.activeElement as HTMLElement;
  return { text: el.textContent?.trim(), visible: el.matches(":focus-visible"), outline: getComputedStyle(el).outlineStyle };
});

test("round 1: a pointer press on a view leaves no keyboard ring, the keyboard still gets one", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const decrypt = page.getByRole("tab", { name: "Decrypt", exact: true });
  const box = await decrypt.boundingBox();
  if (!box) throw new Error("Decrypt tab has no box");
  // Retried: a click that lands before hydration meets no input-modality
  // listener (the same race uat-polish.spec.ts U18 waits out).
  await expect(async () => {
    await page.mouse.click(box.x + 20, box.y + box.height / 2);
    await expect(decrypt).toHaveAttribute("aria-selected", "true", { timeout: 2_000 });
    const pointer = await ringOf(page);
    expect(pointer.text).toBe("Decrypt");
    expect(pointer.outline, "a clicked view must not carry the keyboard ring").toBe("none");
  }).toPass({ timeout: 20_000 });

  // Arrow keys move along the vertical list; the newly focused tab must show the ring.
  await page.keyboard.press("ArrowDown");
  await expect.poll(async () => (await ringOf(page)).text).toBe("Recovery");
  const keyboard = await ringOf(page);
  expect(keyboard.visible).toBe(true);
  expect(keyboard.outline, "keyboard focus must keep its ring").toBe("solid");
});

test("round 2: footer items wrap as whole phrases, never mid-phrase", async ({ page }) => {
  for (const width of [1440, 768, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    const lines = await page.locator("footer").filter({ hasText: "Keymaker is a fork of" }).evaluate(footer => {
      const items = [
        ...footer.querySelectorAll(":scope > div > div:last-child > *"),
        footer.querySelector(".whitespace-nowrap"),
      ].filter(Boolean) as HTMLElement[];
      return items.map(el => {
        const lineHeight = parseFloat(getComputedStyle(el).lineHeight) || 16;
        const range = document.createRange();
        range.selectNodeContents(el);
        return { text: el.textContent?.trim(), lines: Math.round(range.getBoundingClientRect().height / lineHeight) };
      });
    });
    expect(lines.length).toBeGreaterThanOrEqual(4);
    for (const item of lines) expect(item.lines, `${width}px: "${item.text}" must sit on one line`).toBe(1);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), `${width}px overflow`).toBeLessThanOrEqual(0);
  }
});

test("round 3: illustration plates and the task list meet the edges they sit beside", async ({ page }) => {
  for (const width of [1920, 1440, 1024]) {
    await page.setViewportSize({ width, height: 1000 });
    await page.getByRole("tab", { name: "Workspace", exact: true }).click();
    const home = await page.evaluate(() => {
      const r = (s: string) => document.querySelector(s)!.getBoundingClientRect();
      return { hero: r(".km-home-hero").right, list: r(".km-task-list").right };
    });
    expect(Math.abs(home.hero - home.list), `${width}px: hero and task list right edges`).toBeLessThanOrEqual(1);
    await page.getByRole("tab", { name: "Recovery", exact: true }).click();
    const recovery = await page.evaluate(() => {
      const grid = document.querySelector(".km-recovery-grid")!.getBoundingClientRect();
      const art = document.querySelector(".km-recovery-grid > .km-art-wide")!.getBoundingClientRect();
      return { grid: grid.right, art: art.right, left: art.left - grid.left };
    });
    expect(recovery.left).toBeLessThanOrEqual(1);
    expect(Math.abs(recovery.grid - recovery.art), `${width}px: recovery plate right edge`).toBeLessThanOrEqual(1);
  }
});

test("round 4: on a phone the selected view is scrolled into the view strip", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  // Docs sits past the strip's right edge at this width; open it from the command bar.
  await page.keyboard.press("Control+k");
  await page.keyboard.type("Docs");
  await page.keyboard.press("Enter");
  const docs = page.getByRole("tab", { name: "Docs", exact: true });
  await expect(docs).toHaveAttribute("aria-selected", "true");
  await expect.poll(async () => page.evaluate(() => {
    const list = document.querySelector(".km-navigation")!.getBoundingClientRect();
    const item = document.querySelector('.km-navigation [data-state="active"]')!.getBoundingClientRect();
    return item.left >= list.left - 1 && item.right <= list.right + 1;
  }), { message: "the active view must be fully inside the strip" }).toBe(true);
  expect(await page.evaluate(() => scrollY), "the page itself must not jump").toBeLessThan(5);
});

test("round 5: the dice target is a real toggle group with the shared selected style", async ({ page }) => {
  await page.getByRole("tab", { name: "Tools", exact: true }).click();
  const group = page.getByRole("group", { name: "Target" });
  const floor = group.getByRole("button", { name: "128-bit floor" });
  const target = group.getByRole("button", { name: "256-bit target" });
  await expect(target).toHaveAttribute("aria-pressed", "true");
  await expect(floor).toHaveAttribute("aria-pressed", "false");
  await floor.click();
  await expect(floor).toHaveAttribute("aria-pressed", "true");
  await expect(target).toHaveAttribute("aria-pressed", "false");
  // Same selected fill as the Encrypt form's content choice (DESIGN-SYSTEM.md, selection #111A29).
  await expect(floor).toHaveCSS("background-color", "rgb(17, 26, 41)");
  await expect(page.getByRole("heading", { name: "Dice Entropy Calculator" })).toHaveCSS("color", "rgb(158, 197, 255)");
});

test("round 6: no rendered control transitions every property", async ({ page }) => {
  const offenders: string[] = [];
  for (const view of ["Workspace", "Encrypt", "Decrypt", "Recovery", "Audio", "Tools", "Docs"]) {
    await page.getByRole("tab", { name: view, exact: true }).click();
    const found = await page.evaluate(() => [...document.querySelectorAll<HTMLElement>("body *")]
      .filter(el => el.getClientRects().length > 0)
      .filter(el => {
        const cs = getComputedStyle(el);
        return cs.transitionProperty.split(",").some(p => p.trim() === "all") && parseFloat(cs.transitionDuration) > 0;
      })
      .map(el => `${el.tagName.toLowerCase()}.${[...el.classList].slice(0, 3).join(".")}`));
    offenders.push(...found.map(f => `${view}: ${f}`));
  }
  expect(offenders, "transition only the properties that change").toEqual([]);
});

test("round 8: dice target labels stay on one line at every width", async ({ page }) => {
  await page.getByRole("tab", { name: "Tools", exact: true }).click();
  for (const width of [1440, 768, 390, 360, 320]) {
    await page.setViewportSize({ width, height: 900 });
    for (const name of ["128-bit floor", "256-bit target"]) {
      const lines = await page.getByRole("group", { name: "Target" }).getByRole("button", { name }).evaluate(el => {
        const r = document.createRange();
        r.selectNodeContents(el);
        const lineHeight = parseFloat(getComputedStyle(el).lineHeight) || 16;
        return Math.round(r.getBoundingClientRect().height / lineHeight);
      });
      expect(lines, `${width}px: "${name}" wraps`).toBe(1);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), `${width}px overflow`).toBeLessThanOrEqual(0);
  }
});

test("round 9: the audio direction and secret choices expose which one is selected", async ({ page }) => {
  await page.getByRole("tab", { name: "Audio", exact: true }).click();
  const direction = page.getByRole("group", { name: "Direction" });
  const pack = direction.getByRole("button", { name: "Pack into audio", exact: true });
  const unpack = direction.getByRole("button", { name: "Unpack from audio", exact: true });
  await expect(pack).toHaveAttribute("aria-pressed", "true");
  await expect(unpack).toHaveAttribute("aria-pressed", "false");
  const secret = page.getByRole("group", { name: "Secret to pack" });
  await expect(secret.getByRole("button", { name: "Text", exact: true })).toHaveAttribute("aria-pressed", "true");
  await secret.getByRole("button", { name: "File", exact: true }).click();
  await expect(secret.getByRole("button", { name: "File", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(secret.getByRole("button", { name: "File", exact: true })).toHaveCSS("background-color", "rgb(17, 26, 41)");
  await unpack.click();
  await expect(unpack).toHaveAttribute("aria-pressed", "true");
  await expect(pack).toHaveAttribute("aria-pressed", "false");
  await expect(page.getByRole("heading", { name: "Encrypted audio carrier" })).toHaveCSS("color", "rgb(158, 197, 255)");
});

test("round 11: the dropzone hint is never cut off, so the size limit stays readable", async ({ page }) => {
  for (const view of ["Encrypt", "Decrypt"]) {
    await page.getByRole("tab", { name: view, exact: true }).click();
    for (const width of [1440, 390, 360, 320]) {
      await page.setViewportSize({ width, height: 900 });
      const zone = page.locator(".km-dropzone").locator("visible=true").first();
      // The wording depends on the browser ("100 MB max", "1 GB max, saved where
      // you choose", "100 MB to open here · 1 GB to verify"); what matters is
      // that a size limit is stated and, below, that the hint is not cut off.
      await expect(zone).toContainText(/\d+ (MB|GB)\b/);
      const hint = await zone.locator("p").nth(1).evaluate(el => ({ clipped: el.scrollWidth > el.clientWidth + 1, overflow: getComputedStyle(el).textOverflow }));
      expect(hint.clipped, `${view} ${width}px: hint is clipped`).toBe(false);
      expect(hint.overflow, `${view} ${width}px: hint is truncated`).not.toBe("ellipsis");
    }
  }
});

test("round 12: no password action label runs past its button at any width", async ({ page }) => {
  for (const width of [1920, 1440, 1280, 1150, 1100, 1024, 900, 768, 430, 390, 360]) {
    await page.setViewportSize({ width, height: 900 });
    for (const name of ["Copy", "Clear", "Random", "Passphrase"]) {
      const over = await page.getByRole("button", { name, exact: true }).locator("visible=true").first().evaluate(el => {
        const r = el.getBoundingClientRect();
        const range = document.createRange();
        range.selectNodeContents(el);
        const c = range.getBoundingClientRect();
        return Math.max(el.scrollWidth - el.clientWidth, c.right - r.right, r.left - c.left);
      });
      expect(over, `${width}px: "${name}" overflows by ${over}px`).toBeLessThanOrEqual(1);
    }
  }
});

test("round 13: closing a dialog returns focus to what opened it", async ({ page }) => {
  const active = () => page.evaluate(() => document.activeElement?.textContent?.trim() ?? "");
  const kit = page.locator("footer").getByRole("button", { name: "Recovery kit" });
  await kit.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect.poll(active, { message: "focus must return to the footer button" }).toBe("Recovery kit");

  const search = page.getByRole("button", { name: /Search commands/ });
  await search.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog", { name: "Command menu" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect.poll(active, { message: "focus must return to Search commands" }).toMatch(/^Search commands/);

  // A command that opens another dialog keeps focus inside the new one.
  await page.keyboard.press("Enter");
  await page.keyboard.type("recovery kit");
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await expect.poll(() => dialog.evaluate(d => d.contains(document.activeElement))).toBe(true);
});

test("round 14: a dialog taller than a short screen scrolls to its last control", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 });
  await page.locator("footer").getByRole("button", { name: "Recovery kit" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await dialog.evaluate(d => Promise.all(d.getAnimations().map(a => a.finished.catch(() => {}))));
  const box = await dialog.boundingBox();
  if (!box) throw new Error("no dialog box");
  expect(box.y).toBeGreaterThanOrEqual(0);
  expect(box.y + box.height).toBeLessThanOrEqual(568);
  // The last focusable control in the dialog can be scrolled into view and reached.
  const last = dialog.locator("a").last();
  await last.scrollIntoViewIfNeeded();
  await expect(last).toBeInViewport();
});

test.describe("round 16: reduced motion", () => {
  test("removes animation and transition delays, not only durations", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    const timing = await page.evaluate(() => {
      // The seal sweep's segments carry exactly this kind of inline delay.
      const el = document.createElement("div");
      el.className = "seal-reveal";
      el.style.animationDelay = "300ms, 500ms";
      el.style.animationDuration = "200ms, 1200ms";
      el.style.transition = "opacity 150ms ease 200ms";
      document.querySelector(".km-app")!.appendChild(el);
      const cs = getComputedStyle(el);
      const out = { animationDelay: cs.animationDelay, transitionDelay: cs.transitionDelay, animationDuration: cs.animationDuration };
      el.remove();
      return out;
    });
    expect(timing.animationDelay.split(",").map(s => s.trim()).every(d => d === "0s")).toBe(true);
    expect(timing.transitionDelay).toBe("0s");
    expect(timing.animationDuration.split(",").map(s => parseFloat(s)).every(d => d <= 0.01)).toBe(true);
  });
});

test("round 15: rapid open and close leaves no stuck overlay and focus on the opener", async ({ page }) => {
  const kit = page.locator("footer").getByRole("button", { name: "Recovery kit" });
  for (let i = 0; i < 8; i++) {
    await kit.focus();
    await page.keyboard.press("Enter");
    await page.keyboard.press("Escape");
  }
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect.poll(() => page.evaluate(() => getComputedStyle(document.body).pointerEvents)).toBe("auto");
  await expect.poll(() => page.evaluate(() => document.activeElement?.textContent?.trim())).toBe("Recovery kit");
  // Nine toggles of the command bar end open; one Escape closes it cleanly.
  for (let i = 0; i < 9; i++) await page.keyboard.press("Control+k");
  await expect(page.getByRole("dialog", { name: "Command menu" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByRole("tab", { name: "Tools", exact: true }).click({ timeout: 5_000 });
  await expect(page.getByRole("tab", { name: "Tools", exact: true })).toHaveAttribute("aria-selected", "true");
});

test("round 17: the receipt puts input and output on their own lines and breaks names at punctuation", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  const name = "quarterly-report-final-v3-with-a-very-long-file-name.pdf";
  await page.locator("#encrypt-file").setInputFiles({ name, mimeType: "application/pdf", buffer: Buffer.alloc(2048, 7) });
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  const download = page.waitForEvent("download");
  await visible(page.getByRole("button", { name: "Encrypt File" })).click();
  await download;
  const written = page.getByTestId("receipt-written");
  await expect(written).toContainText(`${name} → ${name}.keym`);
  const layout = await written.evaluate(dd => {
    const spans = [...dd.querySelectorAll("span")] as HTMLElement[];
    const from = spans[0]!, to = spans[1]!;
    // Every visual line break inside a name must fall after a hyphen, dot or underscore.
    const badBreaks: string[] = [];
    for (const span of [from, to]) {
      const text = span.firstChild as Text;
      let lastTop: number | null = null;
      for (let i = 0; i < text.length; i++) {
        const r = document.createRange();
        r.setStart(text, i); r.setEnd(text, i + 1);
        // The last non-zero-width rect: for the first character of a wrapped
        // line WebKit also reports a zero-width rect at the end of the line
        // before, which read as a mid-word break.
        const rects = [...r.getClientRects()].filter(x => x.width > 0);
        const top = (rects[rects.length - 1] ?? r.getBoundingClientRect()).top;
        if (lastTop !== null && top > lastTop + 2 && !"-._ →".includes(text.data[i - 1] ?? "")) badBreaks.push(text.data.slice(Math.max(0, i - 6), i + 6));
        lastTop = top;
      }
    }
    return { toStartsNewLine: to.getBoundingClientRect().top > from.getBoundingClientRect().top, badBreaks };
  });
  expect(layout.toStartsNewLine).toBe(true);
  expect(layout.badBreaks, "names broke mid-word").toEqual([]);
});

test("round 18: rolls needed names each target and is never truncated", async ({ page }) => {
  await page.getByRole("tab", { name: "Tools", exact: true }).click();
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    for (const [id, text] of [["rolls-needed-128", "50 for 128-bit"], ["rolls-needed-256", "100 for 256-bit"]] as const) {
      const cell = page.getByTestId(id);
      await expect(cell).toHaveText(text);
      const state = await cell.evaluate(el => ({ clipped: el.scrollWidth > el.clientWidth + 1, ellipsis: getComputedStyle(el).textOverflow === "ellipsis" }));
      expect(state, `${width}px ${id}`).toEqual({ clipped: false, ellipsis: false });
    }
  }
});

test("round 19: closing the shares dialog puts focus on the receipt, not the page", async ({ page }) => {
  test.setTimeout(180_000);
  await visible(page.getByRole("button", { name: "Text", exact: true })).click();
  await visible(page.getByRole("button", { name: /^Advanced/ })).click();
  const sharesSwitch = visible(page.getByRole("switch", { name: "Recovery shares" }));
  await sharesSwitch.click();
  await expect(sharesSwitch).toHaveAttribute("aria-checked", "true");
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill("public demonstration text");
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByText(/Save these \d+ shares now/)).toBeVisible({ timeout: 90_000 });
  await page.getByRole("button", { name: "I have saved these shares" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect.poll(() => page.evaluate(() => document.activeElement?.getAttribute("data-testid")),
    { message: "focus fell to the page instead of the receipt" }).toBe("seal-receipt");
});

test("round 21: the Argon2id sliders are at least 24px to grab, with a visible keyboard ring", async ({ page, browserName }) => {
  await visible(page.getByRole("button", { name: /^Advanced/ })).click();
  for (const name of ["Argon2id time cost", "Argon2id memory", "Argon2id parallelism"]) {
    const slider = visible(page.getByRole("slider", { name }));
    const box = await slider.boundingBox();
    // Rounded to a hundredth of a pixel. Firefox lays the row out at a
    // fractional offset and reports 23.999984741210938 for a 24px control,
    // which is single-precision noise, not a smaller target.
    expect(Math.round(box!.height * 100) / 100, `${name} height`).toBeGreaterThanOrEqual(24);
  }
  const first = visible(page.getByRole("slider", { name: "Argon2id time cost" }));
  // Reached by the keyboard, as a user would: script focus plus an arrow key
  // is not keyboard focus to every engine (Firefox did not match it).
  await first.focus();
  const tab = fullTab(browserName);
  await page.keyboard.press("Shift+" + tab);
  await page.keyboard.press(tab);
  await expect(first).toBeFocused();
  const ring = await first.evaluate(el => ({ visible: el.matches(":focus-visible"), outline: getComputedStyle(el).outlineStyle }));
  expect(ring.visible).toBe(true);
  expect(ring.outline, "a keyboard-focused slider must show a ring").not.toBe("none");
});

test("round 23: text follows the reader's font size, and doubled text still fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  const sizes = () => page.evaluate(() => [...document.querySelectorAll("body *")]
    .filter(e => [...e.childNodes].some(n => n.nodeType === 3 && n.textContent!.trim()) && e.getClientRects().length > 0)
    .map(e => parseFloat(getComputedStyle(e).fontSize)));
  const before = await sizes();
  // What a browser's "font size: very large" does: the root size, not page zoom.
  await page.evaluate(() => { document.documentElement.style.fontSize = "32px"; });
  const after = await sizes();
  const fixed = before.filter((s, i) => (after[i] ?? 0) < s * 1.9).length;
  expect(fixed, "text that ignores the reader's font size").toBe(0);
  for (const view of ["Workspace", "Encrypt", "Decrypt", "Recovery", "Audio", "Tools"]) {
    await page.getByRole("tab", { name: view, exact: true }).click();
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - innerWidth),
      { message: `${view}: doubled text pushes the page sideways` }).toBeLessThanOrEqual(0);
  }
});

test("round 24: a phone held sideways keeps every view and the recovery kit within reach", async ({ page }) => {
  await page.setViewportSize({ width: 844, height: 390 });
  for (const view of ["Workspace", "Encrypt", "Decrypt", "Recovery", "Audio", "Tools", "Docs"]) {
    await page.getByRole("tab", { name: view, exact: true }).click();
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - innerWidth), { message: view }).toBeLessThanOrEqual(0);
  }
  // The empty toast region must not take the header's clicks.
  const search = page.getByRole("button", { name: /Search commands/ });
  await search.click();
  await expect(page.getByRole("dialog", { name: "Command menu" })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.locator("footer").getByRole("button", { name: "Recovery kit" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.evaluate(d => Promise.all(d.getAnimations().map(a => a.finished.catch(() => {}))));
  const box = (await dialog.boundingBox())!;
  expect(box.y).toBeGreaterThanOrEqual(0);
  expect(box.y + box.height).toBeLessThanOrEqual(390);
});

test("round 25: hover fills apply where a pointer hovers, not after a tap", async ({ page }) => {
  // A mouse: hovering a workspace task fills it.
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.getByRole("tab", { name: "Workspace", exact: true }).click();
  const task = page.locator(".km-task").first();
  const rest = await task.evaluate(el => getComputedStyle(el).backgroundColor);
  await task.hover();
  // The fill follows what the engine reports, exactly as Tailwind's hover:
  // does. Headless Firefox reports (hover: none), so there it must not fill.
  const canHover = await page.evaluate(() => matchMedia("(hover: hover)").matches);
  if (canHover) await expect.poll(() => task.evaluate(el => getComputedStyle(el).backgroundColor)).not.toBe(rest);
  else expect(await task.evaluate(el => getComputedStyle(el).backgroundColor)).toBe(rest);

  // Every hand-written .km- hover rule must sit inside @media (hover: hover),
  // so a device that cannot hover never matches it. Read from the loaded
  // stylesheets rather than by emulating a phone: Firefox does not support
  // the isMobile context option.
  const unguarded = await page.evaluate(() => {
    const out: string[] = [];
    const walk = (rules: CSSRuleList, guarded: boolean) => {
      for (const r of Array.from(rules)) {
        if (r instanceof CSSMediaRule) walk(r.cssRules, guarded || /hover:\s*hover/.test(r.conditionText ?? r.media.mediaText));
        else if (r instanceof CSSStyleRule && /\.km-[\w-]+[^,{]*:hover/.test(r.selectorText) && !guarded) out.push(r.selectorText);
      }
    };
    for (const sheet of Array.from(document.styleSheets)) { try { walk(sheet.cssRules, false); } catch { /* cross-origin */ } }
    return out;
  });
  expect(unguarded, "km- hover rules that also apply on a device that cannot hover").toEqual([]);
});

test("round 26: pressing Encrypt keeps keyboard focus, says it is working, and a second press does nothing", async ({ page }) => {
  let downloads = 0;
  page.on("download", () => { downloads++; });
  await appReady(page); // setInputFiles does not wait for the self-test gate
  await page.locator("#encrypt-file").setInputFiles({ name: "demo.txt", mimeType: "text/plain", buffer: Buffer.from("public demonstration") });
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  const button = page.getByTestId("process-button");
  await button.focus();
  await page.keyboard.press("Enter");
  // While working: still focused, aria-disabled, and labelled for what it is doing.
  await expect(button).toHaveAttribute("aria-disabled", "true");
  await expect(button).toHaveText("Encrypting…");
  expect(await button.evaluate(el => el === document.activeElement), "focus left the button when it went busy").toBe(true);
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("seal-receipt")).toBeVisible({ timeout: 60_000 });
  await expect(button).toHaveText("Encrypt File");
  // Encrypt is disabled once its input is cleared, so focus moves to the receipt.
  await expect.poll(() => page.evaluate(() => document.activeElement?.getAttribute("data-testid")), { message: "focus was lost by the end" }).toBe("seal-receipt");
  await page.waitForTimeout(500);
  expect(downloads, "a second press during the operation produced a second file").toBe(1);
});

test("round 27: a failed decrypt says why beside the button, and the message stays", async ({ page }) => {
  await useTextMode(page);
  const armored = await encryptText(page, "public demonstration text", STRONG_PASSWORD);
  await page.getByRole("tab", { name: "Decrypt", exact: true }).click();
  await useTextMode(page);
  await visible(page.locator("textarea")).fill(armored);
  await visible(page.getByPlaceholder("Enter decryption password")).fill("not-the-password-for-this-demo-01");
  const button = visible(page.getByTestId("process-button"));
  await button.click();
  const error = page.getByTestId("process-error");
  await expect(error).toBeVisible({ timeout: 60_000 });
  await expect(error).toHaveAttribute("role", "alert");
  await expect(error).toContainText(/password or key file may be incorrect/i);
  await expect(button).toHaveAttribute("aria-describedby", /decrypt-process-error/);
  // Rendered under the button, which can sit at the bottom of the window.
  await expect(error).toBeInViewport();
  // A toast would be gone by now; the reason must still be on screen.
  await page.waitForTimeout(7_000);
  await expect(error).toBeVisible();
  // Not carried over to the other mode.
  await page.getByRole("tab", { name: "Encrypt", exact: true }).click();
  await expect(page.getByTestId("process-error")).toHaveCount(0);
});

test("round 28: disclosures name the panel they control, and never a missing one", async ({ page }) => {
  const dangling = () => page.evaluate(() => [...document.querySelectorAll("[aria-controls]")]
    .filter(el => el.getClientRects().length > 0)
    .flatMap(el => el.getAttribute("aria-controls")!.split(/\s+/).filter(id => !document.getElementById(id)).map(id => `${el.textContent?.trim().slice(0, 30)} -> #${id}`)));
  const advanced = visible(page.getByRole("button", { name: /^Advanced/ }));
  await expect(advanced).toHaveAttribute("aria-controls", "advanced-panel");
  await advanced.click();
  await expect(page.locator("#advanced-panel")).not.toHaveAttribute("inert");
  expect(await dangling()).toEqual([]);
  await page.getByTestId("sealed-toggle").click();
  expect(await dangling()).toEqual([]);
  await page.getByTestId("sealed-toggle").click();
  expect(await dangling(), "collapsed sealed status must not point at a removed panel").toEqual([]);
  await page.getByRole("tab", { name: "Tools", exact: true }).click();
  const log = page.getByRole("button", { name: /Check a roll log/ });
  await log.click();
  await expect(log).toHaveAttribute("aria-controls", "roll-log-panel");
  expect(await dangling()).toEqual([]);
});

test("round 29: a command that changes view is not undone by focus returning to the old tab", async ({ page }) => {
  await page.getByRole("tab", { name: "Docs", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Docs");
  await page.keyboard.press("Control+k");
  await expect(page.getByRole("dialog", { name: "Command menu" })).toBeVisible();
  await page.keyboard.type("encrypt");
  await expect(page.getByRole("option").first()).toHaveText(/^Encrypt/);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  // Long enough for the close animation and the focus return to have run.
  await page.waitForTimeout(600);
  await expect(page.getByRole("tab", { name: "Encrypt", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Encrypt");
  expect(await page.evaluate(() => document.activeElement?.textContent?.trim())).toBe("Encrypt");
});

async function axe(page: Page) {
  await page.evaluate(async () => {
    await document.fonts.ready;
    await Promise.all(document.getAnimations()
      .filter(a => a.effect?.getTiming().iterations !== Infinity)
      .map(a => a.finished.catch(() => {})));
  });
  const results = await new AxeBuilder({ page })
    .options({ rules: { "label-content-name-mismatch": { enabled: true } } })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  return results.violations.map(v => `[${v.impact}] ${v.id}: ${v.nodes.map(n => n.target.join(" ")).join(", ")}`);
}

test("round 31: the states these rounds added pass an axe WCAG 2.2 AA scan", async ({ page }) => {
  test.setTimeout(180_000);
  // Inline failure (round 27), on a phone where the wrapped layouts apply.
  await page.setViewportSize({ width: 390, height: 844 });
  await useTextMode(page);
  const armored = await encryptText(page, "public demonstration text", STRONG_PASSWORD);
  // Receipt with focus (round 26), dice and audio choice groups (rounds 5, 9).
  expect(await axe(page), "encrypt with the receipt").toEqual([]);
  await page.getByRole("tab", { name: "Decrypt", exact: true }).click();
  await useTextMode(page);
  await visible(page.locator("textarea")).fill(armored);
  await visible(page.getByPlaceholder("Enter decryption password")).fill("not-the-password-for-this-demo-01");
  await visible(page.getByTestId("process-button")).click();
  await expect(page.getByTestId("process-error")).toBeVisible({ timeout: 60_000 });
  expect(await axe(page), "decrypt with the inline failure").toEqual([]);
  for (const view of ["Workspace", "Encrypt", "Recovery", "Audio", "Tools", "Docs"]) {
    await page.getByRole("tab", { name: view, exact: true }).click();
    expect(await axe(page), view).toEqual([]);
  }
});

test("round 32: every Tab stop on Encrypt at phone width is on screen and visibly focused", async ({ page, browserName }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.evaluate(() => { (document.activeElement as HTMLElement | null)?.blur(); scrollTo(0, 0); });
  const problems: string[] = [];
  let stops = 0;
  const tab = fullTab(browserName);
  for (let i = 0; i < 60; i++) {
    await page.keyboard.press(tab);
    const r = await page.evaluate(() => {
      const a = document.activeElement as HTMLElement | null;
      if (!a || a === document.body) return null;
      const b = a.getBoundingClientRect();
      const cs = getComputedStyle(a);
      const ring = (cs.outlineStyle !== "none" && parseFloat(cs.outlineWidth) > 0) || (!!cs.boxShadow && cs.boxShadow !== "none");
      return {
        name: (a.getAttribute("aria-label") || a.textContent || a.id || a.tagName).trim().slice(0, 30),
        ring, inView: b.bottom > 0 && b.top < innerHeight && b.width > 0,
      };
    });
    if (!r) break;
    stops++;
    if (!r.ring) problems.push(`${r.name}: no focus ring`);
    if (!r.inView) problems.push(`${r.name}: focused off screen`);
  }
  expect(stops, "the walk reached nothing").toBeGreaterThan(10);
  expect(problems).toEqual([]);
});

test("round 34: typing starts no animations; idle starts nothing at all", async ({ page }) => {
  await page.evaluate(() => {
    (window as unknown as { __anims: string[] }).__anims = [];
    document.addEventListener("animationstart", e => (window as unknown as { __anims: string[] }).__anims.push(`${e.animationName} on ${(e.target as HTMLElement).className}`), true);
  });
  const password = visible(page.getByPlaceholder("Enter a strong password"));
  await password.click();
  await password.pressSequentially("correct-horse-battery", { delay: 20 });
  await page.waitForTimeout(3_000);
  expect(await page.evaluate(() => (window as unknown as { __anims: string[] }).__anims), "an animation ran on a routine re-render").toEqual([]);
});

test("round 35: text field boundaries reach 3:1 against the card (WCAG 1.4.11)", async ({ page }) => {
  const ratio = await page.locator("#password").locator("visible=true").first().evaluate(el => {
    const rgb = (c: string) => c.match(/[\d.]+/g)!.slice(0, 3).map(Number);
    const lum = ([r, g, b]: number[]) => {
      const f = (v: number) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
      return 0.2126 * f(r!) + 0.7152 * f(g!) + 0.0722 * f(b!);
    };
    let ground = el.parentElement!;
    while (ground && rgb(getComputedStyle(ground).backgroundColor).length && getComputedStyle(ground).backgroundColor.includes("0, 0, 0, 0")) ground = ground.parentElement!;
    const [a, b] = [lum(rgb(getComputedStyle(el).borderTopColor)), lum(rgb(getComputedStyle(ground).backgroundColor))].sort((x, y) => y - x);
    return (a! + 0.05) / (b! + 0.05);
  });
  expect(ratio).toBeGreaterThanOrEqual(3);
});

test("round 36: encrypt, verify and decrypt with the keyboard alone", async ({ page }) => {
  test.setTimeout(180_000);
  const SECRET = "public demonstration text for a keyboard-only journey";
  const press = async (locator: ReturnType<Page["locator"]>, key = "Enter") => { await locator.focus(); await page.keyboard.press(key); };

  // Encrypt: Text mode, type the secret and a password, press Encrypt.
  await press(visible(page.getByRole("button", { name: "Text", exact: true })), "Space");
  await visible(page.getByPlaceholder("Enter text to encrypt")).focus();
  await page.keyboard.insertText(SECRET);
  await visible(page.getByPlaceholder("Enter a strong password")).focus();
  await page.keyboard.insertText(STRONG_PASSWORD);
  await press(visible(page.getByTestId("process-button")));
  await page.waitForFunction(() => ((document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value ?? "").startsWith("keym2:"), null, { timeout: 90_000 });
  const armored = await page.evaluate(() => (document.querySelector("#output-text") as HTMLTextAreaElement).value);

  // Decrypt view, reached from the keyboard: the command bar.
  await page.keyboard.press("Control+k");
  await expect(page.getByRole("dialog", { name: "Command menu" })).toBeVisible();
  await page.keyboard.type("decrypt");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Decrypt");
  await press(visible(page.getByRole("button", { name: "Text", exact: true })), "Space");
  await visible(page.getByPlaceholder("Enter text to decrypt")).focus();
  await page.keyboard.insertText(armored);
  await visible(page.getByPlaceholder("Enter decryption password")).focus();
  await page.keyboard.insertText(STRONG_PASSWORD);

  // Verify only, by Space on the switch, then Enter on the button.
  const verify = visible(page.getByRole("switch", { name: /Verify only/ }));
  await press(verify, "Space");
  await expect(verify).toHaveAttribute("aria-checked", "true");
  await press(visible(page.getByTestId("process-button")));
  await expect(page.getByTestId("verify-result")).toBeVisible({ timeout: 90_000 });
  expect(await page.evaluate(() => (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value ?? ""), "verify must not reveal").not.toContain(SECRET);

  // Then decrypt for real.
  await press(verify, "Space");
  await expect(verify).toHaveAttribute("aria-checked", "false");
  const password = visible(page.getByPlaceholder("Enter decryption password"));
  if (!(await password.inputValue())) { await password.focus(); await page.keyboard.insertText(STRONG_PASSWORD); }
  await press(visible(page.getByTestId("process-button")));
  await page.waitForFunction((s) => (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value === s, SECRET, { timeout: 90_000 });
});

test("round 37: Stop during a slow encryption keeps focus, names what stopped, writes nothing", async ({ page }) => {
  let downloads = 0;
  page.on("download", () => { downloads++; });
  await appReady(page); // setInputFiles does not wait for the self-test gate
  await page.locator("#encrypt-file").setInputFiles({ name: "demo.txt", mimeType: "text/plain", buffer: Buffer.from("public demonstration") });
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Advanced/ })).click();
  // The slowest Argon2id the form allows, so there is time to press Stop.
  for (const name of ["Argon2id time cost", "Argon2id memory"]) {
    await visible(page.getByRole("slider", { name })).focus();
    await page.keyboard.press("End");
  }
  const button = visible(page.getByTestId("process-button"));
  await button.focus();
  await page.keyboard.press("Enter");
  await expect(button).toHaveText("Encrypting…");
  await page.getByTestId("cancel-operation").focus();
  await page.keyboard.press("Enter");
  await expect(button).toHaveText("Encrypt File");
  await expect(page.getByText("The encryption was cancelled. Your password and file are still here.").first()).toBeVisible();
  await expect.poll(() => button.evaluate(el => el === document.activeElement), { message: "Stop dropped focus" }).toBe(true);
  await page.waitForTimeout(1_000);
  expect(downloads).toBe(0);
  await expect(page.getByTestId("seal-receipt")).toHaveCount(0);
});

test("round 38: status notices share one border and fill strength", async ({ page }) => {
  // Every rendered box whose border is a status hue at partial opacity must be the 40% border.
  const strengths = async () => page.evaluate(() => [...document.querySelectorAll<HTMLElement>("div, p, section")]
    .filter(el => el.getClientRects().length > 0)
    .map(el => ({ el, cs: getComputedStyle(el) }))
    .filter(({ cs }) => cs.borderTopStyle !== "none" && /color-mix|rgba|oklab|\/ 0\./.test(cs.borderTopColor) && parseFloat(cs.borderTopWidth) > 0)
    .map(({ el, cs }) => {
      const alpha = (c: string) => { const m = c.match(/\/\s*([\d.]+)\)|rgba\([^)]*,\s*([\d.]+)\)/); return m ? Number(m[1] ?? m[2]) : 1; };
      return { id: el.id || el.className.toString().slice(0, 40), border: alpha(cs.borderTopColor), fill: alpha(cs.backgroundColor) };
    })
    .filter(x => x.border > 0 && x.border < 1));
  await page.getByRole("tab", { name: "Tools", exact: true }).click();
  await page.getByRole("button", { name: /Check a roll log/ }).click();
  const tools = await strengths();
  const log = tools.find(x => x.id === "roll-log-panel");
  expect(log, "roll log panel not measured").toBeTruthy();
  expect(log!.border).toBeCloseTo(0.4, 2);
  expect(log!.fill).toBeCloseTo(0.1, 2);
  for (const x of tools) expect(x.border, `${x.id} border strength`).toBeCloseTo(0.4, 2);
});

test("round 39: every text field's boundary reaches 3:1, on every view", async ({ page }) => {
  const measure = () => page.evaluate(() => {
    const rgba = (c: string) => { const m = c.match(/[\d.]+/g)!.map(Number); return [m[0]!, m[1]!, m[2]!, m[3] ?? 1]; };
    const lum = ([r, g, b]: number[]) => { const f = (v: number) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f(r!) + 0.7152 * f(g!) + 0.0722 * f(b!); };
    const ground = (el: Element) => { let e = el.parentElement; while (e) { const c = rgba(getComputedStyle(e).backgroundColor); if (c[3]! > 0.5) return c; e = e.parentElement; } return [9, 10, 12, 1]; };
    return [...document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>("input:not([type=hidden]):not([type=range]):not([type=checkbox]):not([type=file]), textarea")]
      .filter(e => e.getClientRects().length > 0)
      .map(e => {
        const [x, y] = [lum(rgba(getComputedStyle(e).borderTopColor)), lum(ground(e))].sort((a, b) => b - a);
        return { name: e.placeholder || e.id, ratio: (x! + 0.05) / (y! + 0.05) };
      });
  });
  const low: string[] = [];
  for (const view of ["Encrypt", "Decrypt", "Audio", "Tools"]) {
    await page.getByRole("tab", { name: view, exact: true }).click();
    if (view === "Encrypt" || view === "Decrypt") await useTextMode(page);
    const fields = await measure();
    expect(fields.length, `${view}: no fields measured`).toBeGreaterThan(0);
    for (const f of fields) if (f.ratio < 3) low.push(`${view} ${f.name}: ${f.ratio.toFixed(2)}:1`);
  }
  expect(low).toEqual([]);
});

test("round 42: the password feedback has the form's spacing, not 2px", async ({ page }) => {
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  const gap = await page.evaluate(() => {
    const feedback = document.getElementById("password-feedback")!;
    const actions = [...document.querySelectorAll("button")].find(b => b.textContent?.trim() === "Passphrase" && b.getClientRects().length)!;
    return feedback.getBoundingClientRect().top - actions.getBoundingClientRect().bottom;
  });
  expect(gap, "gap between the password actions and their feedback").toBeGreaterThanOrEqual(6);
});

test("round 46: choice labels stay on one line and inside their pill down to 320px", async ({ page }) => {
  const check = async (where: string) => page.evaluate((where) => [...document.querySelectorAll<HTMLElement>(".km-input-choice")]
    .filter(el => el.getClientRects().length > 0)
    .flatMap(el => {
      const r = document.createRange(); r.selectNodeContents(el);
      const text = r.getBoundingClientRect(); const box = el.getBoundingClientRect();
      const lines = Math.round(text.height / (parseFloat(getComputedStyle(el).lineHeight) || 18));
      const out: string[] = [];
      if (lines > 1) out.push(`${where} "${el.textContent?.trim()}" wraps`);
      if (text.left < box.left - 1 || text.right > box.right + 1) out.push(`${where} "${el.textContent?.trim()}" spills`);
      return out;
    }), where);
  const problems: string[] = [];
  for (const width of [390, 360, 320]) {
    await page.setViewportSize({ width, height: 800 });
    for (const view of ["Encrypt", "Decrypt", "Audio", "Tools"]) {
      await page.getByRole("tab", { name: view, exact: true }).click();
      problems.push(...await check(`${view} ${width}px`));
    }
  }
  expect(problems).toEqual([]);
});

test("round 47: under reduced motion nothing these rounds touched animates longer than 1ms", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.evaluate(() => {
    const w = window as unknown as { __long: string[] };
    w.__long = [];
    const note = (e: Event) => {
      const t = e.target as HTMLElement; const cs = getComputedStyle(t);
      const d = parseFloat(e.type.startsWith("animation") ? cs.animationDuration : cs.transitionDuration) * 1000;
      if (d > 1) w.__long.push(`${e.type} ${d}ms on ${t.className.toString().slice(0, 40)}`);
    };
    document.addEventListener("animationstart", note, true);
    document.addEventListener("transitionrun", note, true);
  });
  await page.locator("footer").getByRole("button", { name: "Recovery kit" }).click();
  await page.keyboard.press("Escape");
  await page.getByRole("tab", { name: "Decrypt", exact: true }).click();
  await page.getByRole("tab", { name: "Encrypt", exact: true }).click();
  await useTextMode(page);
  await encryptText(page, "public demonstration text", STRONG_PASSWORD);
  await expect(page.getByTestId("seal-receipt")).toBeVisible();
  expect(await page.evaluate(() => (window as unknown as { __long: string[] }).__long)).toEqual([]);
});

test("round 48: switching views faster than the transitions ends on the last one, settled", async ({ page }) => {
  const views = ["Decrypt", "Recovery", "Audio", "Tools", "Docs", "Workspace", "Encrypt"];
  const boxes = new Map<string, { x: number; y: number; height: number }>();
  for (const v of views) boxes.set(v, (await page.getByRole("tab", { name: v, exact: true }).boundingBox())!);
  for (let round = 0; round < 3; round++) for (const v of views) { const b = boxes.get(v)!; await page.mouse.click(b.x + 20, b.y + b.height / 2); }
  const tools = boxes.get("Tools")!;
  await page.mouse.click(tools.x + 20, tools.y + tools.height / 2);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Tools");
  await expect.poll(() => page.evaluate(() => [...document.querySelectorAll("[role=tabpanel]")]
    .filter(e => e.getClientRects().length > 0).map(e => getComputedStyle(e).opacity))).toEqual(["1"]);
});

/*
 * Round 33 backlog. Counts re-renders through React's DevTools hook: a fiber
 * that re-rendered carries a new props object, one that bailed out through
 * `memo` keeps the old one. Baseline before the change was 24 re-renders of
 * each pane for 24 keystrokes.
 */
test("round 33 backlog: typing a password does not re-render the inspector or the workflow list", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("keymaker.guided", "off");
    const ids = ["container-inspector", "workflow-steps"];
    const seen = new Map<string, unknown>();
    type Fiber = { tag: number; memoizedProps: Record<string, unknown> | null; return: Fiber | null; child: Fiber | null; sibling: Fiber | null };
    const counts: Record<string, number> = { "container-inspector": 0, "workflow-steps": 0 };
    (window as unknown as { __renders: Record<string, number> }).__renders = counts;
    const owner = (f: Fiber) => { let p = f.return; while (p && ![0, 11, 14, 15].includes(p.tag)) p = p.return; return p; };
    (window as unknown as Record<string, unknown>).__REACT_DEVTOOLS_GLOBAL_HOOK__ = {
      supportsFiber: true, isDisabled: false, renderers: new Map(),
      inject() { return 1; },
      checkDCE() {}, onScheduleFiberRoot() {}, onPostCommitFiberRoot() {}, onCommitFiberUnmount() {},
      onCommitFiberRoot(_id: number, root: { current: Fiber }) {
        const stack: Fiber[] = [root.current];
        while (stack.length) {
          const f = stack.pop()!;
          const tid = f.tag === 5 ? f.memoizedProps?.["data-testid"] : undefined;
          if (typeof tid === "string" && ids.includes(tid)) {
            const o = owner(f);
            if (o) { if (seen.has(tid) && seen.get(tid) !== o.memoizedProps) counts[tid] = (counts[tid] ?? 0) + 1; seen.set(tid, o.memoizedProps); }
          }
          if (f.sibling) stack.push(f.sibling);
          if (f.child) stack.push(f.child);
        }
      },
    };
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.reload();
  await page.waitForFunction(() => {
    const el = document.querySelector("footer button");
    return !!el && Object.keys(el).some(k => k.startsWith("__reactProps$"));
  });
  await useTextMode(page);
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill("public demonstration text");
  await expect(page.getByTestId("container-inspector")).toBeVisible();
  await expect(page.getByTestId("workflow-steps")).toBeVisible();
  const reset = () => page.evaluate(() => {
    const c = (window as unknown as { __renders: Record<string, number> }).__renders;
    for (const k of Object.keys(c)) c[k] = 0;
  });
  const read = () => page.evaluate(() => ({ ...(window as unknown as { __renders: Record<string, number> }).__renders }));
  const field = visible(page.getByPlaceholder("Enter a strong password"));
  await field.focus();
  await reset();
  // Type one key at a time and note each time the list's markup changes:
  // those are the only re-renders it should cost.
  const list = page.getByTestId("workflow-steps");
  let markup = await list.evaluate(e => e.outerHTML);
  let changes = 0;
  for (const ch of STRONG_PASSWORD) {
    await page.keyboard.type(ch);
    const now = await list.evaluate(e => e.outerHTML);
    if (now !== markup) { changes++; markup = now; }
  }
  const counts = await read();
  expect(counts["container-inspector"]).toBe(0);
  // The list still follows the password (the password step turns ready), and
  // re-renders no more often than what it draws changes.
  expect(changes).toBeGreaterThanOrEqual(1);
  expect(counts["workflow-steps"]).toBeGreaterThanOrEqual(1);
  expect(counts["workflow-steps"]).toBeLessThanOrEqual(changes);
});
