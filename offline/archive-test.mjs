// Disposable local signature, simulated certificate. No credentials, Sigstore
// client, network calls or permanent packages are needed for these tests.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, sign, verify } from "node:crypto";
import { cpSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { makeTar, tarMember } from "../scripts/release-tarball-testkit.mjs";
import { archiveName, pack, unpack } from "./archive.mjs";
import { checkHTML, policy, sha, version } from "./gates.mjs";
import { signedFiles, verifyRelease } from "./release.mjs";

const base = mkdtempSync(join(tmpdir(), "keymaker-offline-test-"));
after(() => rmSync(base, { recursive:true, force:true }));
const temp = () => mkdtempSync(join(base, "USB ü "));
const built = "offline/dist";
const html = readFileSync(join(built, "keymaker.html"));
const sums = readFileSync(join(built, "SHA256SUMS"));
const revision = checkHTML(html.toString()).revision;
const wrong = (revision[0] === "0" ? "1" : "0") + revision.slice(1);
const tag = "v" + version;
const issuer = "https://token.actions.githubusercontent.com";
const identity = "https://github.com/404SecNotFound/Keymaker-v2/.github/workflows/release.yml@refs/tags/" + tag;
const {publicKey, privateKey} = generateKeyPairSync("ed25519");
const signature = sign(null, sums, privateKey).toString("base64");
const bundle = Buffer.from(JSON.stringify({messageSignature:{signature}}));

const simulated = async (b, bytes, options) => {
  assert.equal(options.certificateIssuer, issuer);
  assert.ok(new RegExp(options.certificateIdentityURI).test(identity));
  assert.ok(verify(null, bytes, publicKey, Buffer.from(b.messageSignature.signature,"base64")),
    "bad test signature");
  return {identity:{subjectAlternativeName:identity, extensions:{issuer}}};
};
const unused = () => assert.fail("signature verifier should not be reached");
function signedCopy() {
  const dir = temp();
  cpSync(built, dir, {recursive:true});
  writeFileSync(join(dir,"SHA256SUMS.sigstore"), bundle, {flag:"wx"});
  return dir;
}

// Construct a second archive independently, including intentionally malformed
// variants. Compare all bytes, even metadata and padding ignored by some tools.
const root = "keymaker-offline-" + tag + "/";
const names = ["keymaker.html", "SHA256SUMS", "SHA256SUMS.sigstore"].map(n => root + n);
const member = (name, data, options) => tarMember(name, data, {magic:"posix", ...options});
const tar = parts => makeTar(parts, {record:false});
const fixture = (h = html, m = sums, s = bundle) =>
  tar([member(names[0], h), member(names[1], m), member(names[2], s)]);
const valid = fixture();

async function refuse(bytes, error, check = unused, rev = revision, expectedTag = tag, digest = sha(bytes)) {
  const dir = temp();
  const file = join(dir,"test.tar"), out = join(dir,"opened");
  writeFileSync(file, bytes);
  await assert.rejects(unpack(file, rev, expectedTag, digest, out, check), error);
  assert.deepEqual(readdirSync(dir), ["test.tar"]);
}

test("repeatable archive, signed round trip and no overwrite", async () => {
  const dir = signedCopy();
  const parent = temp(), other = temp();
  const report = await pack(dir, revision, tag, parent, simulated);
  assert.equal(archiveName, "keymaker-offline-" + tag + ".tar");
  assert.equal(report.archiveSha256, sha(valid));
  assert.equal(report.archiveBytes, valid.length);
  assert.deepEqual(await pack(signedCopy(), revision, tag, other, simulated), report);
  for (const folder of [parent,other]) assert.ok(readFileSync(join(folder,archiveName)).equals(valid));
  await assert.rejects(pack(dir, revision, tag, parent, simulated), {code:"EEXIST"});
  const out = join(parent,"opened");
  const open = () => unpack(join(parent,archiveName),revision,tag,report.archiveSha256,out,simulated);
  assert.equal((await open()).hash, sha(html));
  assert.equal((await verifyRelease(out,revision,tag,simulated)).hash, sha(html));
  for (const name of signedFiles) assert.ok(readFileSync(join(out,name)).equals(readFileSync(join(dir,name))));
  await assert.rejects(open(), {code:"EEXIST"});
});

test("verified snapshots survive source substitution during the asynchronous check", async () => {
  const dir = signedCopy(), parent = temp();
  const report = await pack(dir, revision, tag, parent, async (...args) => {
    for (const name of signedFiles) writeFileSync(join(dir,name),"changed");
    return simulated(...args);
  });
  const path = join(parent,archiveName);
  assert.ok(readFileSync(path).equals(valid));
  const out = join(parent,"opened");
  await unpack(path,revision,tag,report.archiveSha256,out,async (...args) => {
    writeFileSync(path,"changed");
    return simulated(...args);
  });
  assert.equal((await verifyRelease(out,revision,tag,simulated)).hash, sha(html));
});

test("unsigned, wrong-channel and rejected signing inputs produce no archive", async () => {
  const signed = signedCopy(), parent = temp();
  await assert.rejects(pack(built,revision,tag,parent,unused), /unexpected or missing/);
  await assert.rejects(pack(signed,wrong,tag,parent,unused), /source revision/);
  await assert.rejects(pack(signed,revision,tag+"x",parent,unused), /release tag/);
  await assert.rejects(pack(signed,revision,tag,parent,async () => { throw Error("untrusted"); }), /untrusted/);
  assert.deepEqual(readdirSync(parent), []);
});

test("CLI rejects unsigned builds and extra verifier arguments", () => {
  const parent = temp();
  for (const [args, reason] of [
    [["pack",built,revision,tag,parent], /unexpected or missing/],
    [["pack",signedCopy(),revision,tag,parent,"--skip-verification"], /Usage/],
    [["unpack","test.tar",revision,tag,parent], /Usage/],
  ]) {
    const run = spawnSync(process.execPath,["offline/archive.mjs", ...args], {encoding:"utf8"});
    assert.equal(run.status, 1);
    assert.match(run.stderr, reason);
  }
  assert.deepEqual(readdirSync(parent), []);
});

test("require the independently supplied digest, revision and tag", async () => {
  await refuse(valid,/trusted archive SHA/,unused,revision,tag,"short");
  await refuse(valid,/digest mismatch/,unused,revision,tag,sha("other"));
  await refuse(valid,/source revision/,unused,wrong);
  await refuse(valid,/release tag/,unused,revision,tag+"x");
});

test("reject linked, empty and oversized packages before parsing", async () => {
  const dir = temp(), file = join(dir,"archive"), out = join(dir,"opened");
  writeFileSync(file,valid);
  for (const [name,link] of [["symlink",symlinkSync],["hardlink",linkSync]]) {
    const path = join(dir,name);
    link(file,path);
    await assert.rejects(unpack(path,revision,tag,sha(valid),out,unused), /regular file/);
  }
  const large = join(dir,"large");
  writeFileSync(large,"");
  for (const size of [0,18 * 1024 * 1024]) {
    truncateSync(large,size);
    await assert.rejects(unpack(large,revision,tag,sha(valid),out,unused), /file size/);
  }
  assert.ok(!existsSync(out));
});

// Supply the digest of each changed fixture so the checks beneath the outer
// digest must pass or reject on their own merits.
const [a,b,c] = names.map(n => member(n,"x"));
for (const [name, bytes, reason] of [
  ["missing signature",tar([a,b]),/members/],
  ["duplicate file",tar([a,b,b]),/members/],
  ["extra file",tar([a,b,c,member(root+"other","x")]),/more than 3/],
  ["reordered entries",tar([b,a,c]),/members/],
  ["hosted root",tar([member("keymaker-"+tag+"/keymaker.html","x"),b,c]),/members/],
  ["parent path",tar([member(root+"../other","x"),b,c]),/part/],
  ["symlink member",tar([member(names[0],"",{type:"2"}),b,c]),/only regular/],
  ["directory member",tar([member(names[0],"",{type:"5",mode:0o755}),b,c]),/regular files/],
  ["changed permissions",tar([member(names[0],"x",{mode:0o755}),b,c]),/noncanonical/],
  ["corrupt header",tar([member(names[0],"x",{badChecksum:true}),b,c]),/checksum/],
  ["nonzero padding",tar([member(names[0],"x",{dirtyPad:true}),b,c]),/padding/],
  ["truncation",tar([a,b,c]).subarray(0,-1),/zero block/],
  ["appended zeros",Buffer.concat([tar([a,b,c]),Buffer.alloc(512)]),/noncanonical/],
  ["trailing data",Buffer.concat([tar([a,b,c]),a]),/follow the end/],
]) test("refuse " + name, () => refuse(bytes,reason));

test("reject altered HTML, manifest, bundle and substituted verifier identity", async () => {
  await refuse(fixture(Buffer.from("different file")), /policy must precede/);
  await refuse(fixture(html,Buffer.from(sha("other")+"  keymaker.html\n")), /manifest mismatch/);
  await refuse(fixture(html,sums,Buffer.from([0xff])), /encoded data/);
  await refuse(fixture(html,sums,Buffer.alloc(1024*1024+1)), /bundle size/);
  await refuse(fixture(html,sums,'{"dsseEnvelope":{}}'), /DSSE/);
  await refuse(fixture(html,sums,'{"messageSignature":{"signature":"AA=="}}'), /bad test signature/, simulated);
  await refuse(valid,/certificate identity/,async () => ({
    identity:{subjectAlternativeName:identity+"x", extensions:{issuer}}
  }));
  await refuse(valid,/certificate issuer/,async () => ({
    identity:{subjectAlternativeName:identity, extensions:{issuer:issuer+".invalid"}}
  }));
});

test("a second internally consistent HTML and manifest cannot borrow the signature", async () => {
  const source = html.toString();
  const js = source.slice(source.indexOf("<script>") + 8, source.indexOf("</script>"));
  const altered = source.replace("<script>", "<script> ").replace(policy(js), policy(" " + js));
  assert.notEqual(checkHTML(altered).hash, sha(html));
  await refuse(fixture(altered,sha(altered)+"  keymaker.html\n"), /bad test signature/,simulated);
});
