// Local negative controls. No network, persistent key, real certificate or
// signing token. The injected verifier checks a throwaway signature and supplies
// synthetic certificate fields to the same policy used by the release CLI.
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, verify } from "node:crypto";
import { cpSync, linkSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync,
  symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, after } from "node:test";
import { checkHTML, policy, sha, version } from "./gates.mjs";
import { inspect, legs, stage, verifyRelease } from "./release.mjs";

const base = mkdtempSync(join(tmpdir(), "keymaker-offline-"));
after(() => rmSync(base, {recursive:true, force:true}));
const built = "offline/dist";
const html = readFileSync(join(built, "keymaker.html"));
const revision = checkHTML(html.toString()).revision;
const tag = "v" + version;
const wrong = (revision[0] === "0" ? "1" : "0") + revision.slice(1);
// A second internally consistent build for the byte-agreement and signature
// checks. Editing the title alone now fails the embedded shell digest.
const source = html.toString();
const js = source.slice(source.indexOf("<script>") + "<script>".length, source.indexOf("</script>"));
const altered = source.replace("<script>", "<script> ").replace(policy(js), policy(" " + js));
assert.notEqual(sha(altered), sha(html));
assert.equal(checkHTML(altered).revision, revision);
const sums = bytes => sha(bytes) + "  keymaker.html\n";
function copy() {
  const dir = mkdtempSync(join(base, "copy-"));
  cpSync(built, dir, {recursive:true});
  return dir;
}
function matrix() {
  const dir = mkdtempSync(join(base, "matrix-"));
  for (const leg of legs) cpSync(built, join(dir, leg), {recursive:true});
  return dir;
}
function replace(dir) {
  writeFileSync(join(dir, "keymaker.html"), altered);
  writeFileSync(join(dir, "SHA256SUMS"), sums(altered));
}
test("exact canonical manifest and source", () => {
  assert.equal(inspect(built, revision).report.hash, sha(html));
  assert.throws(() => inspect(built, wrong), /unexpected source/);
});
for (const [name, line] of [
  ["duplicate", sums(html).repeat(2)],
  ["parent path", sums(html).replace("keymaker.html","../keymaker.html")],
  ["different name", sums(html).replace("keymaker.html","index.html")],
  ["changed hash", sums(altered)],
  ["truncated", sums(html).trimEnd()],
  ["additional entry", sums(html) + sha(html) + "  other.html\n"],
]) test("refuse " + name, () => {
  const dir = copy();
  writeFileSync(join(dir, "SHA256SUMS"), line);
  assert.throws(() => inspect(dir, revision), /manifest mismatch/);
});
test("extra files, stale signatures, symlinks and hard links are forbidden", () => {
  for (const name of [".unexpected", "SHA256SUMS.sigstore"]) {
    const dir = copy();
    writeFileSync(join(dir, name), "data");
    assert.throws(() => inspect(dir, revision), /unexpected or missing/);
  }
  for (const link of [symlinkSync, linkSync]) {
    const dir = copy();
    const target = join(dir, "keymaker.html");
    const outside = dir + "-original";
    renameSync(target, outside);
    link(outside, target);
    assert.throws(() => inspect(dir, revision), /regular file/);
  }
});
test("changed executable fails even after recomputing the file checksum", () => {
  const dir = copy();
  const changed = html.toString().replace("<script>", "<script> ");
  writeFileSync(join(dir, "keymaker.html"), changed);
  writeFileSync(join(dir, "SHA256SUMS"), sums(changed));
  assert.throws(() => inspect(dir, revision), /policy or executable hash/);
});
test("changed layout fails even after recomputing the file checksum", () => {
  const dir = copy();
  const changed = source.replace("Local prototype</title>", "Different copy</title>");
  writeFileSync(join(dir, "keymaker.html"), changed);
  writeFileSync(join(dir, "SHA256SUMS"), sums(changed));
  assert.throws(() => inspect(dir, revision), /shell hash mismatch/);
});
test("require all three named rebuilds and byte equality", () => {
  const dir = matrix();
  const out = join(base, "candidate");
  const leg = join(dir, legs[1]);
  const away = dir + "-away";
  renameSync(leg, away);
  assert.throws(() => stage(dir, out, revision), /unexpected or missing/);
  renameSync(away, leg);
  assert.equal(stage(dir, out, revision).hash, sha(html));
  assert.throws(() => stage(dir, out, revision), {code:"EEXIST"});
  replace(leg);
  assert.throws(() => stage(dir, out + "-2", revision), /disagree/);
  mkdirSync(join(dir, "unexpected"));
  assert.throws(() => stage(dir, out + "-3", revision), /unexpected or missing/);
});
test("unsigned or wrong-channel inputs cannot pass the release check", async () => {
  await assert.rejects(verifyRelease(built, revision, tag), /unexpected or missing/);
  await assert.rejects(verifyRelease(built, revision, tag + "x"), /unexpected release tag/);
  const dir = copy();
  const path = join(dir, "SHA256SUMS.sigstore");
  const unused = () => assert.fail("signature service must not be called");
  for (const [bundle, reason] of [
    [{dsseEnvelope:{}, messageSignature:{}}, /DSSE/],
    [{}, /no messageSignature/],
    [{messageSignature:[]}, /malformed signature/],
  ]) {
    writeFileSync(path, JSON.stringify(bundle));
    await assert.rejects(verifyRelease(dir, revision, tag, unused), reason);
  }
});
test("ephemeral rehearsal binds exact bytes, tag identity and issuer", async () => {
  const dir = copy();
  const {publicKey, privateKey} = generateKeyPairSync("ed25519");
  const signature = sign(null, Buffer.from(sums(html)), privateKey);
  const bundle = {messageSignature:{signature:signature.toString("base64")}};
  writeFileSync(join(dir, "SHA256SUMS.sigstore"), JSON.stringify(bundle));
  const issuer = "https://token.actions.githubusercontent.com";
  const identity = "https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/release.yml@refs/tags/" + tag;
  const fixture = (san = identity, provider = issuer) => async (b, bytes, options) => {
    assert.equal(options.certificateIssuer, issuer);
    const url = new RegExp(options.certificateIdentityURI);
    assert.ok(url.test(identity) && !url.test(identity + "x"));
    assert.ok(verify(null, bytes, publicKey, Buffer.from(b.messageSignature.signature,"base64")), "bytes changed");
    return {identity:{subjectAlternativeName:san,extensions:{issuer:provider}}};
  };
  const check = (...args) => verifyRelease(dir, revision, tag, fixture(...args));
  assert.equal((await check()).hash, sha(html));
  await assert.rejects(check(identity + "x"), /certificate identity/);
  await assert.rejects(check(identity.replace("refs/tags/", "refs/heads/")), /certificate identity/);
  await assert.rejects(check(identity, issuer + ".invalid"), /certificate issuer/);
  replace(dir);
  await assert.rejects(check(), /bytes changed/);
});
