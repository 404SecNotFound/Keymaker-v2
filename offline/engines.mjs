import { chromium, firefox, webkit } from "playwright";
import { realpathSync } from "node:fs";
import assert from "node:assert/strict";

// Optional second Playwright-compatible Firefox, always in addition to the
// pinned build. Two paths into one installation are not two browser versions.
export const engines = [chromium, firefox, webkit];
export { webkit };
const extra = process.env.KEYMAKER_EXTRA_FIREFOX;
if (extra !== undefined) {
  assert.ok(extra, "expected an additional Firefox executable");
  const executablePath = realpathSync(extra);
  assert.notEqual(executablePath, realpathSync(firefox.executablePath()), "duplicate Firefox installation");
  engines.push({
    name: () => "firefox-extra",
    launch: async () => {
      const pinned = await firefox.launch();
      const version = pinned.version();
      await pinned.close();
      const other = await firefox.launch({executablePath});
      if (other.version() === version) {
        await other.close();
        throw Error("duplicate Firefox version " + version);
      }
      return other;
    },
  });
}
if (process.argv.length > 2) throw Error("The offline suite runs all configured browsers");
