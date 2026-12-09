import { test, expect } from "@playwright/test";

/**
 * A click on the Text pill that lands before React hydrates does nothing, and
 * `goto` resolves before hydration. On a loaded machine that made the first
 * step of many specs fail minutes later, as a field that never appeared.
 * `useTextMode` retries until the pill is pressed; this holds every script
 * chunk back so the first click is sure to land early, and fails without the
 * retry.
 */
import { useTextMode } from "./helpers";

// Delay every script chunk so `goto` resolves and the first click lands on
// server-rendered HTML, as it does on a loaded machine.
test("useTextMode takes effect even when the click lands before hydration", async ({ page }) => {
  await page.route("**/_next/static/chunks/**", async (route) => {
    await new Promise((r) => setTimeout(r, 1500));
    await route.continue();
  });
  await page.goto("/", { waitUntil: "commit" });
  await page.getByRole("button", { name: "Text", exact: true }).first().waitFor();
  await useTextMode(page);
  await expect(page.getByPlaceholder("Enter text to encrypt").first()).toBeVisible({ timeout: 15_000 });
});
