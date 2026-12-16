// Independent from Next's out/ and the hosted manifest. The comparison
// job needs only Node and a trusted checkout of the release source.
import assert from "node:assert/strict";
import { lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_ISSUER, verifyManifestSignature } from "../scripts/verify-manifest.mjs";
import { checkHTML, version } from "./gates.mjs";

export const legs = ["offline-primary", "offline-spaced", "offline-alternate"];
const files = ["keymaker.html", "SHA256SUMS"];
const bundleName = "SHA256SUMS.sigstore";

function inventory(dir, expected) {
  assert.ok(lstatSync(dir).isDirectory(), "expected a directory without links");
  assert.deepEqual(readdirSync(dir).sort(), [...expected].sort(), "unexpected or missing entries");
}

function read(dir, name, limit) {
  const path = join(dir, name);
  const stat = lstatSync(path);
  assert.ok(stat.isFile() && stat.nlink === 1, "expected an unlinked regular file");
  assert.ok(stat.size > 0 && stat.size <= limit, "unexpected file size");
  return readFileSync(path);
}

// Use a single canonical line. Never use a path supplied by the manifest.
// Hash the exact file, including its final LF. Reject lossy UTF-8 conversion.
export function inspect(dir, revision, signed = false) {
  inventory(dir, signed ? [...files, bundleName] : files);
  const html = read(dir, "keymaker.html", 16 * 1024 * 1024);
  const text = html.toString("utf8");
  assert.ok(Buffer.from(text).equals(html), "invalid UTF-8");
  const report = checkHTML(text);
  assert.equal(report.revision, revision, "unexpected source revision");
  const manifest = read(dir, "SHA256SUMS", 256);
  assert.ok(Buffer.from(report.hash + "  keymaker.html\n").equals(manifest), "manifest mismatch");
  return { html, manifest, report };
}

export function stage(builds, destination, revision) {
  inventory(builds, legs);
  const [first, ...rest] = legs.map(leg => inspect(join(builds, leg), revision));
  for (const copy of rest) {
    assert.ok(copy.manifest.equals(first.manifest) && copy.html.equals(first.html),
      "independent offline builds disagree");
  }
  // Refuse to reuse an earlier candidate, especially a signed one.
  mkdirSync(destination);
  writeFileSync(join(destination, "keymaker.html"), first.html, { flag:"wx" });
  writeFileSync(join(destination, "SHA256SUMS"), first.manifest, { flag:"wx" });
  return inspect(destination, revision).report;
}

// The release identity and issuer are fixed by this verifier, never by
// the candidate or by a local environment variable. The CLI has no test mode.
export async function verifyRelease(dir, revision, tag, verifyImpl) {
  assert.equal(tag, "v" + version, "unexpected release tag");
  const { manifest, report } = inspect(dir, revision, true);
  const bundle = JSON.parse(read(dir, bundleName, 1024 * 1024).toString("utf8"));
  assert.ok(!Array.isArray(bundle?.messageSignature), "malformed signature");
  await verifyManifestSignature({
    bundle, manifest, issuer:DEFAULT_ISSUER,
    identity:"https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/release.yml@refs/tags/" + tag,
    verifyImpl: verifyImpl ?? (async (...args) => (await import("sigstore")).verify(...args)),
  });
  return report;
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [command, dir, revision, arg, ...extra] = process.argv.slice(2);
  assert.equal(extra.length, 0, "unexpected arguments");
  if (command === "check" && dir && revision && !arg) {
    console.log("Checked files only (unsigned)", inspect(dir, revision).report);
  } else if (command === "stage" && dir && revision && arg) {
    console.log("Three identical builds (unsigned)", stage(dir, arg, revision));
  } else if (command === "verify" && dir && revision && arg) {
    console.log("Verified release signature and files", await verifyRelease(dir, revision, arg));
  } else {
    throw Error("Usage: node offline/release.mjs check DIR SHA | stage BUILDS SHA NEW_DIR | verify DIR SHA TAG");
  }
}
