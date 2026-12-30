import { defineConfig, devices } from "@playwright/test";

// The comparison job has only the staged file. Never start the hosted server
// or quietly drop an engine when its browser binary is missing.
if (process.env.KEYMAKER_SEEDQR_OFFLINE !== "1") throw Error("Run npm run test:offline-ui");
const extra = process.env.KEYMAKER_EXTRA_FIREFOX;
if (extra === "") throw Error("Expected an additional Firefox executable");

export default defineConfig({
  testDir: "../tests/browser",
  testMatch: [
    "seed-entry.spec.ts", "seedqr-import.spec.ts", "session-privacy.spec.ts",
    "device-rehearsal.spec.ts", "emergency-checklist.spec.ts",
  ],
  projects: [
    { name: "chromium", use: devices["Desktop Chrome"] },
    { name: "firefox", use: devices["Desktop Firefox"] },
    { name: "webkit", use: devices["Desktop Safari"] },
    ...(extra ? [{
      name: "firefox-extra",
      use: { ...devices["Desktop Firefox"], launchOptions: { executablePath: extra } },
    }] : []),
  ],
  forbidOnly: true,
  retries: 0,
  workers: 2,
  timeout: 120_000,
  expect: { timeout: 30_000 },
  reporter: [["list"], ["json"]],
  use: { trace: "off", screenshot: "off", video: "off" },
});
