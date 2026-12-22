// Disposable local signature, simulated certificate. No credentials, Sigstore
// client, network calls or permanent packages are needed for these tests.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { rehearse, simulatedProvenance, simulateSigning } from "./archive-rehearsal.mjs";
import { cpSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { makeTar, tarMember } from "../scripts/release-tarball-testkit.mjs";
import { archiveName, pack, recover, unpack } from "./archive.mjs";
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
const {issuer, identity, bundle, simulated} = simulateSigning(sums);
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

test("rehearsal leaves only the original HTML and manifest in a fresh browser directory", async () => {
  const parent = temp(), out = join(parent,"browser");
  const report = await rehearse(built, revision, out);
  assert.equal(report.simulated, true);
  assert.equal(report.htmlSha256, sha(html));
  assert.deepEqual(readdirSync(parent), ["browser"]);
  assert.deepEqual(readdirSync(out).sort(), ["SHA256SUMS", "keymaker.html"]);
  assert.ok(readFileSync(join(out,"keymaker.html")).equals(html));
  assert.ok(readFileSync(join(out,"SHA256SUMS")).equals(sums));
  await assert.rejects(verifyRelease(out, revision, tag, unused), /unexpected or missing/);
  await assert.rejects(rehearse(built, revision, out), {code:"EEXIST"});
});

test("rehearsal refuses stale signatures and unrelated revisions before staging", async () => {
  const out = join(temp(),"browser");
  await assert.rejects(rehearse(signedCopy(), revision, out), /unexpected or missing/);
  await assert.rejects(rehearse(built, wrong, out), /source revision/);
  assert.ok(!existsSync(out));
});

const verified = () => simulatedProvenance(sha(valid));
const encode = records => Buffer.from(JSON.stringify(records));
function download() {
  const dir = temp(), path = join(dir,"--untrusted download"), out = join(dir,"opened");
  writeFileSync(path,valid);
  return {path, out};
}

test("connected recovery pins GitHub certificate policy and uses a private snapshot", async () => {
  const {path, out} = download();
  let snapshot;
  const run = (cmd, args, options) => {
    assert.equal(cmd, "gh");
    assert.deepEqual(args, [
      "attestation", "verify", "keymaker-offline-" + tag + ".tar",
      "--hostname", "github.com", "--repo", "404SecNotFound/Keymaker-v2",
      "--cert-identity", identity, "--cert-oidc-issuer", issuer,
      "--source-ref", "refs/tags/" + tag, "--source-digest", revision, "--signer-digest", revision,
      "--deny-self-hosted-runners", "--predicate-type", "https://slsa.dev/provenance/v1",
      "--digest-alg", "sha256", "--format", "json",
    ]);
    snapshot = options.cwd;
    assert.ok(readFileSync(join(snapshot,archiveName)).equals(valid));
    writeFileSync(path, "replaced during verification");
    return encode(verified());
  };
  const report = await recover(path,revision,tag,out,run,simulated);
  assert.equal(report.archiveSha256, sha(valid));
  assert.ok(readFileSync(join(out,"keymaker.html")).equals(html));
  assert.ok(!existsSync(snapshot));
});

test("invalid local inputs never invoke gh or the manifest verifier", async () => {
  const {path, out} = download();
  const early = () => assert.fail("must reject before contacting GitHub");
  await assert.rejects(recover(path,revision.slice(1),tag,out,early,unused), /full source revision/);
  await assert.rejects(recover(path,revision,tag+"x",out,early,unused), /release tag/);
  linkSync(path,path+"-link");
  await assert.rejects(recover(path,revision,tag,out,early,unused), /regular file/);
  assert.ok(!existsSync(out));
});

test("failed verifier, malformed results and unverified bundle data cannot authorize recovery", async () => {
  const {path, out} = download();
  let snapshot;
  await assert.rejects(recover(path,revision,tag,out,(_cmd,_args,opts) => {
    snapshot = opts.cwd;
    throw Error("gh verification failed");
  },unused), /gh verification failed/);
  assert.ok(!existsSync(snapshot));
  for (const result of [Buffer.from([255]), Buffer.from("["), encode([]), encode(null),
    encode(verified()[0]), encode([{attestation:verified()[0].verificationResult}])]) {
    await assert.rejects(recover(path,revision,tag,out,() => result,unused),
      /encoded data|JSON|missing verified provenance/);
  }
  assert.ok(!existsSync(out));
});

for (const [name, change] of [
  ["different predicate", s => { s.predicateType = "https://example.org/other"; }],
  ["hosted archive", s => { s.subject[0].name = "keymaker-" + tag + ".tar.gz"; }],
  ["other digest", s => { s.subject[0].digest.sha256 = sha("another build"); }],
  ["no subjects", s => { s.subject = []; }],
  ["extra subject", s => { s.subject.push(s.subject[0]); }],
  ["unrelated digest in predicate", s => { s.predicate = {subject:s.subject}; delete s.subject; }],
]) test("refuse provenance with " + name, async () => {
  const {path, out} = download();
  const records = verified();
  change(records[0].verificationResult.statement);
  await assert.rejects(recover(path,revision,tag,out,() => encode(records),unused),
    /missing verified provenance/);
  assert.ok(!existsSync(out));
});

test("attestation cannot replace the archive digest check, source check or manifest signature", async () => {
  const {path, out} = download();
  const ok = () => encode(verified());
  await assert.rejects(recover(path,revision,tag,out,(_cmd,_args,opts) => {
    writeFileSync(join(opts.cwd,archiveName), "changed during verification");
    return ok();
  },unused), /archive digest mismatch/);
  await assert.rejects(recover(path,wrong,tag,out,ok,unused), /source revision/);
  await assert.rejects(recover(path,revision,tag,out,ok,async () => {
    throw Error("bad manifest signature");
  }), /bad manifest signature/);
  assert.ok(!existsSync(out));
});

test("recover CLI refuses extra arguments and fails closed without gh", () => {
  const {path, out} = download();
  for (const [extra, reason] of [[["--skip-verification"], /Usage/], [[], /ENOENT/]]) {
    const args = ["offline/archive.mjs","recover",path,revision,tag,out,...extra];
    const run = spawnSync(process.execPath,args,{encoding:"utf8",env:{PATH:temp()}});
    assert.equal(run.status, 1);
    assert.match(run.stderr, reason);
    assert.ok(!existsSync(out));
  }
});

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
