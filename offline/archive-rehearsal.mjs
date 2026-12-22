// Test harness only. No real signing identity, network or retained archive.
// Only the two unsigned files recovered from this run reach the browsers.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, sign, verify } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { archiveName, pack, recover } from "./archive.mjs";
import { version } from "./gates.mjs";
import { inspect, signedFiles, verifyRelease } from "./release.mjs";

const tag = "v" + version;

export function simulateSigning(manifest) {
  const issuer = "https://token.actions.githubusercontent.com";
  const identity = "https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/release.yml@refs/tags/" + tag;
  const {publicKey, privateKey} = generateKeyPairSync("ed25519");
  const signature = sign(null, manifest, privateKey).toString("base64");
  const bundle = Buffer.from(JSON.stringify({simulated:true, messageSignature:{signature}}));
  const simulated = async (b, bytes, options) => {
    assert.equal(options.certificateIssuer, issuer);
    assert.ok(new RegExp(options.certificateIdentityURI).test(identity));
    assert.ok(verify(null, bytes, publicKey, Buffer.from(b.messageSignature.signature,"base64")),
      "bad test signature");
    return {identity:{subjectAlternativeName:identity, extensions:{issuer}}};
  };
  return {issuer, identity, bundle, simulated};
}

// Simulate the output shape of gh. No certificate or timestamp is issued.
export function simulatedProvenance(digest) {
  return [{verificationResult:{statement:{
    predicateType:"https://slsa.dev/provenance/v1",
    subject:[{name:"keymaker-offline-" + tag + ".tar", digest:{sha256:digest}}],
  }}}];
}

export async function rehearse(agreed, revision, destination) {
  const source = inspect(agreed, revision);
  const {bundle, simulated} = simulateSigning(source.manifest);
  const temp = mkdtempSync(join(tmpdir(), "keymaker-rehearsal-"));
  try {
    const signed = join(temp, "signed");
    const recovered = join(temp, "USB copy ü");
    const expected = [source.html, source.manifest, bundle];
    mkdirSync(signed);
    signedFiles.forEach((name, i) => writeFileSync(join(signed, name), expected[i], {flag:"wx"}));
    const packed = await pack(signed, revision, tag, temp, simulated);
    const archive = join(temp, archiveName);
    const records = simulatedProvenance(packed.archiveSha256);
    await recover(archive, revision, tag, recovered, () => Buffer.from(JSON.stringify(records)), simulated);
    await verifyRelease(recovered, revision, tag, simulated);
    const copy = inspect(recovered, revision, true);
    const files = [copy.html, copy.manifest, copy.signature];
    const names = signedFiles.map(name => archiveName.slice(0, -4) + "/" + name);
    // Cross-check with the system tar reader. Never extract paths to disk.
    assert.equal(execFileSync("tar", ["-tf", archive], {encoding:"utf8"}), names.join("\n") + "\n");
    for (const [i, name] of names.entries()) {
      const member = execFileSync("tar", ["-xOf", archive, name], {maxBuffer: 17 * 1024 * 1024});
      assert.ok(files[i].equals(expected[i]) && files[i].equals(member), "archive differs at " + name);
    }
    mkdirSync(destination, {mode:0o700});
    for (const i of [1, 0]) {
      writeFileSync(join(destination, signedFiles[i]), files[i], {flag:"wx", mode:0o600});
    }
    const staged = inspect(destination, revision);
    assert.ok(staged.html.equals(source.html) && staged.manifest.equals(source.manifest));
    return {simulated:true, archiveSha256:packed.archiveSha256, htmlSha256:staged.report.hash, revision};
  } finally {
    rmSync(temp, {recursive:true, force:true});
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  if (args.length !== 3 || !args.every(Boolean)) {
    throw Error("Usage: node offline/archive-rehearsal.mjs AGREED_DIR SHA NEW_DIR");
  }
  console.log("Recovered unsigned browser inputs from test archive", await rehearse(...args));
}
