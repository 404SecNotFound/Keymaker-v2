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
import { checkCandidate } from "./candidate.mjs";
import { preflight } from "./preflight.mjs";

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

// A fixture for the public metadata lookups only. No tag or remote is needed.
function checkTag({args, head = revision, kind = "tag", target = revision, status = "behind", changed, moved = false} = {}) {
  const annotation = "a".repeat(40);
  const root = "repos/404SecNotFound/Keymaker-v2/";
  const paths = [".github/workflows/release.yml", ".github/workflows/offline.yml", "package.json"];
  const ref = "git/ref/tags/" + tag;
  const expected = [ref, "git/tags/" + annotation, "compare/main..." + revision + "?per_page=1",
    ...paths.map(path => "contents/" + path + "?ref=" + revision), ref];
  let index = 0;
  const run = (command, args, options) => {
    if (command === "git") {
      assert.deepEqual(args, ["rev-parse","HEAD"]);
      return head + "\n";
    }
    assert.equal(command, "gh");
    const path = expected[index++];
    assert.deepEqual(args.slice(0, 6), ["api","--hostname","github.com","--method","GET",root + path]);
    assert.ok(options.timeout > 0 && options.maxBuffer > 0 && !options.shell);
    if (path === ref) return Buffer.from(JSON.stringify({
      ref:"refs/tags/" + tag, object:{type:kind, sha:moved && index > 1 ? "b".repeat(40) : annotation},
    }));
    if (index === 2) return Buffer.from(JSON.stringify({tag, sha:annotation, object:{type:"commit",sha:target}}));
    if (index === 3) {
      assert.deepEqual(args.slice(6), ["--jq",".status"]);
      return Buffer.from(status + "\n");
    }
    assert.deepEqual(args.slice(6), ["-H","Accept: application/vnd.github.raw+json"]);
    const file = paths[index - 4];
    return file === changed ? Buffer.from("different") : readFileSync(new URL("../" + file, import.meta.url));
  };
  if (args) {
    const id = checkCandidate(args, run);
    assert.equal(index, expected.length);
    assert.equal(id, annotation);
    return id;
  }
  const result = preflight(tag, revision, run);
  assert.equal(index, expected.length);
  assert.deepEqual(result, {repository:"404SecNotFound/Keymaker-v2",tag,revision,annotation,status});
}

test("candidate check only reads the tagged revision and rechecks the ref", () => {
  checkTag();
  checkTag({status:"identical"});
});
test("candidate check refuses invalid inputs before contacting GitHub", () => {
  let calls = 0;
  for (const [name, sha] of [["refs/heads/" + tag, revision], [tag + "-rc", revision],
    ["v0.0.0" === tag ? "v1.0.0" : "v0.0.0", revision], [tag, revision.slice(0, 8)]]) {
    assert.throws(() => preflight(name, sha, () => calls++), /Expected/);
  }
  assert.equal(calls, 0);
});
test("candidate check requires a stable annotated tag and an independent target", () => {
  assert.throws(() => checkTag({kind:"commit"}), /annotated/);
  assert.throws(() => checkTag({target:wrong}), /expected commit/);
  assert.throws(() => checkTag({moved:true}), /changed during/);
});
test("candidate check requires main ancestry and reviewed files", () => {
  for (const status of ["ahead","diverged","unknown",""]) {
    assert.throws(() => checkTag({status}), /not confirmed/);
  }
  for (const changed of [".github/workflows/release.yml", ".github/workflows/offline.yml", "package.json"]) {
    assert.throws(() => checkTag({changed}), /differs from the reviewed checkout/);
  }
});
test("candidate check stops on unavailable or malformed metadata", () => {
  assert.throws(() => preflight(tag, revision, () => { throw Error("offline"); }), /Cannot read/);
  assert.throws(() => preflight(tag, revision, () => Buffer.from("{")), SyntaxError);
});

test("manual candidate checks the reviewed revision at start and immediately before signing", () => {
  const id = checkTag({args:["start", tag, revision, revision]});
  checkTag({args:["confirm", tag, revision, revision, id]});
  for (const phase of ["start", "confirm"]) {
    const args = [phase, tag, revision, revision, ...(phase === "start" ? [] : [id])];
    for (const expected of ["", revision.slice(0,8), revision + "\n", wrong]) {
      const altered = args.with(2, expected);
      assert.throws(() => checkCandidate(altered, () => assert.fail("unexpected query")),
        expected === wrong ? /Workflow revision/ : /full reviewed commit/);
    }
    assert.throws(() => checkTag({args, head:wrong}), /Checkout differs/);
    assert.throws(() => checkTag({args, target:wrong}), /directly/);
    assert.throws(() => checkTag({args, moved:true}), /changed during/);
    assert.throws(() => checkTag({args, status:"diverged"}), /not confirmed/);
    assert.throws(() => checkCandidate(args, command => {
      if (command === "git") return revision;
      throw Error("no metadata");
    }), /Cannot read/);
  }
});

test("confirmation refuses absent or replaced annotations even for the same commit", () => {
  const args = ["confirm", tag, revision, revision];
  for (const tail of [[], [""], ["abcd"]]) {
    assert.throws(() => checkTag({args:args.concat(tail)}), /original annotation/);
  }
  assert.throws(() => checkTag({args:[...args, "b".repeat(40)]}), /changed since preflight/);
});
