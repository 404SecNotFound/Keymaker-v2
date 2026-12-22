// Independent from Next's out/ and the hosted manifest. The comparison
// job needs only Node and a trusted checkout of the release source.
import assert from "node:assert/strict";
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readSync,
  readdirSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_ISSUER, verifyManifestSignature } from "../scripts/verify-manifest.mjs";
import { checkHTML, version } from "./gates.mjs";

export const legs = ["offline-primary", "offline-spaced", "offline-alternate"];
export const repository = "404SecNotFound/Keymaker-v2";
export const releaseIdentity = tag =>
  "https://github.com/" + repository + "/.github/workflows/release.yml@refs/tags/" + tag;
const files = ["keymaker.html", "SHA256SUMS"];
export const signedFiles = Object.freeze([...files, "SHA256SUMS.sigstore"]);
const htmlLimit = 16 * 1024 * 1024;
const manifestLimit = 256;
const bundleLimit = 1024 * 1024;

function inventory(dir, expected) {
  assert.ok(lstatSync(dir).isDirectory(), "expected a directory without links");
  assert.deepEqual(readdirSync(dir).sort(), [...expected].sort(), "unexpected or missing entries");
}

// Limit the read itself, including when an input changes after the initial stat.
export function readRegular(path, limit) {
  const stat = lstatSync(path);
  assert.ok(stat.isFile() && stat.nlink === 1, "expected an unlinked regular file");
  assert.ok(stat.size > 0 && stat.size <= limit, "unexpected file size");
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const current = fstatSync(fd);
    assert.ok(current.isFile() && current.nlink === 1 && current.ino === stat.ino &&
      current.dev === stat.dev && current.size === stat.size, "input changed before read");
    const bytes = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, null);
      assert.ok(count > 0, "truncated input");
      offset += count;
    }
    assert.equal(readSync(fd, Buffer.alloc(1), 0, 1, null), 0, "input grew during read");
    return bytes;
  } finally {
    closeSync(fd);
  }
}

export function readCandidate(dir, signed = false) {
  inventory(dir, signed ? signedFiles : files);
  const html = readRegular(join(dir, files[0]), htmlLimit);
  const manifest = readRegular(join(dir, files[1]), manifestLimit);
  if (!signed) return { html, manifest };
  return { html, manifest, signature: readRegular(join(dir, signedFiles[2]), bundleLimit) };
}

// Use a single canonical line. Never use a path supplied by the manifest.
// Hash the exact file, including its final LF. Reject lossy UTF-8 conversion.
function inspectBytes({ html, manifest }, revision) {
  assert.ok(html.length > 0 && html.length <= htmlLimit && manifest.length > 0 &&
    manifest.length <= manifestLimit, "unexpected file size");
  const text = html.toString("utf8");
  assert.ok(Buffer.from(text).equals(html), "invalid UTF-8");
  const report = checkHTML(text);
  assert.equal(report.revision, revision, "unexpected source revision");
  assert.ok(Buffer.from(report.hash + "  keymaker.html\n").equals(manifest), "manifest mismatch");
  return report;
}

export function inspect(dir, revision, signed = false) {
  const candidate = readCandidate(dir, signed);
  return { ...candidate, report: inspectBytes(candidate, revision) };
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
export async function verifySignedBytes(candidate, revision, tag, verifyImpl) {
  assert.equal(tag, "v" + version, "unexpected release tag");
  const report = inspectBytes(candidate, revision);
  const { manifest, signature } = candidate;
  assert.ok(signature.length > 0 && signature.length <= bundleLimit, "unexpected bundle size");
  const bundle = JSON.parse(new TextDecoder("utf-8", { fatal:true }).decode(signature));
  assert.ok(!Array.isArray(bundle?.messageSignature), "malformed signature");
  await verifyManifestSignature({
    bundle, manifest, issuer:DEFAULT_ISSUER,
    identity:releaseIdentity(tag),
    verifyImpl: verifyImpl ?? (async (...args) => (await import("sigstore")).verify(...args)),
  });
  return report;
}

export async function verifyRelease(dir, revision, tag, verifyImpl) {
  assert.equal(tag, "v" + version, "unexpected release tag");
  return verifySignedBytes(readCandidate(dir, true), revision, tag, verifyImpl);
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
