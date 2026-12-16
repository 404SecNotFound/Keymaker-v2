// Local rehearsal for a separate, versioned offline archive. No signing,
// downloads or workflow integration here. The CLI always uses real Sigstore.
import assert from "node:assert/strict";
import { mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { readTar } from "../scripts/release-tarball.mjs";
import { sha, version } from "./gates.mjs";
import { readCandidate, readRegular, signedFiles, verifySignedBytes } from "./release.mjs";

const root = "keymaker-offline-v" + version;
export const archiveName = root + ".tar";
// HTML <= 16 MiB, bundle <= 1 MiB, plus manifest, headers and padding.
// No gzip layer, timestamps, host-specific permissions or optional records.
const limit = 17 * 1024 * 1024 + 4096;
const block = 512;
const paths = signedFiles.map(name => root + "/" + name);

// Only three fixed paths. POSIX ustar headers with zero uid, gid and mtime.
// The independent repository reader checks all generated headers and data.
function header(path, size) {
  assert.ok(Buffer.byteLength(path) < 100, "offline archive path too long");
  const h = Buffer.alloc(block);
  const field = (at, width, n) => {
    const digits = n.toString(8);
    assert.ok(digits.length < width, "tar field overflow");
    h.write(digits.padStart(width - 1, "0") + "\0", at, "ascii");
  };
  h.write(path, 0, "ascii");
  field(100, 8, 0o644);
  field(108, 8, 0);
  field(116, 8, 0);
  field(124, 12, size);
  field(136, 12, 0);
  h.fill(32, 148, 156);
  h.write("0", 156);
  h.write("ustar\x0000", 257, "ascii");
  field(148, 7, h.reduce((sum, b) => sum + b, 0));
  return h;
}

function encode({ html, manifest, signature }) {
  const parts = [];
  for (const [i, bytes] of [html, manifest, signature].entries()) {
    parts.push(header(paths[i], bytes.length), bytes, Buffer.alloc((block - bytes.length % block) % block));
  }
  return Buffer.concat([...parts, Buffer.alloc(2 * block)]);
}

function decode(bytes) {
  const members = readTar(bytes, { maxMembers: 3, maxNameBytes: 300 });
  assert.deepEqual(members.map(m => m.path), paths, "wrong offline archive members");
  assert.ok(members.every(m => !m.dir), "expected regular files");
  const [html, manifest, signature] = members.map(m => m.data);
  const snapshot = { html, manifest, signature };
  // readTar also accepts GNU headers, extra zero records and other safe
  // permissions. This archive has exactly one representation per snapshot.
  assert.ok(encode(snapshot).equals(bytes), "noncanonical offline archive");
  return snapshot;
}

function sameFiles(a, b) {
  for (const key of ["html", "manifest", "signature"]) {
    assert.ok(a[key].equals(b[key]), key + " changed during packaging");
  }
}

// Never reopen an input to construct the output after awaiting the verifier.
export async function pack(dir, revision, tag, parent, verifyImpl) {
  const snapshot = readCandidate(dir, true);
  const report = await verifySignedBytes(snapshot, revision, tag, verifyImpl);
  const bytes = encode(snapshot);
  sameFiles(snapshot, decode(bytes));
  const path = join(parent, archiveName);
  writeFileSync(path, bytes, { flag: "wx", mode: 0o600 });
  assert.ok(readRegular(path, limit).equals(bytes), "archive changed after writing");
  return { archive: archiveName, archiveSha256: sha(bytes), archiveBytes: bytes.length, ...report };
}

// The expected digest comes from a separately verified attestation. The
// message signature covers the manifest, so it cannot pin the tar bytes.
export async function unpack(path, revision, tag, expected, destination, verifyImpl) {
  assert.match(expected, /^[0-9a-f]{64}$/, "expected a trusted archive SHA-256");
  const bytes = readRegular(path, limit);
  assert.ok(sha(bytes) === expected, "archive digest mismatch");
  const snapshot = decode(bytes);
  const report = await verifySignedBytes(snapshot, revision, tag, verifyImpl);
  // Only local constants become filenames. Never overwrite an existing
  // directory, even an empty one. Write the runnable file last.
  mkdirSync(destination, { mode: 0o700 });
  const files = [snapshot.html, snapshot.manifest, snapshot.signature];
  for (let i = files.length - 1; i >= 0; i--) {
    writeFileSync(join(destination, signedFiles[i]), files[i], { flag: "wx", mode: 0o600 });
  }
  sameFiles(snapshot, readCandidate(destination, true));
  return { archiveSha256: expected, ...report };
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const [command, input, revision, tag, arg, destination] = args;
  if (command === "pack" && args.length === 5 && args.every(Boolean)) {
    console.log("Verified and packaged offline files", await pack(input, revision, tag, arg));
  } else if (command === "unpack" && args.length === 6 && args.every(Boolean)) {
    console.log("Verified offline archive and files", await unpack(input, revision, tag, arg, destination));
  } else {
    throw Error("Usage: node offline/archive.mjs pack SIGNED_DIR SHA TAG OUTPUT_PARENT | unpack TAR SHA TAG TRUSTED_TAR_SHA256 NEW_DIR");
  }
}
