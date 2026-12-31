// The publish gate (R01), made executable.
//
// deploy.yml and release.yml build, sign and publish. The suites that decide
// whether those bytes are fit to publish live in four other workflows. Nothing
// in YAML makes "deploy" wait for "tests" unless a `needs` edge says so, and
// the failure mode of a missing edge is invisible: the deploy still turns
// green, having tested nothing. A signature over untested bytes proves only
// that CI built them.
//
// So this asserts the edges exist. On both publishing channels the terminal
// job (deploy / publish) must transitively depend on every verification
// workflow, and each of those must be reachable through a `workflow_call` so it
// runs on this run's commit rather than beside it. Remove any `needs` entry, or
// the `workflow_call` trigger from a suite, and this fails naming the gap.
//
// Deliberately not a YAML library: every other workflow gate in this repo
// (deploy-base-path.cjs, verifying-doc.cjs) hand-reads the file for the same
// reason — no dependency in the toolchain that inspects the supply chain.
//
// To watch the control bite: delete "verify-browser" from build.needs in
// deploy.yml and re-run; this reports that deploy no longer waits for the
// browser suite. Restore it and it passes.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WF = join(ROOT, ".github", "workflows");

let failures = 0;
const ok = (msg) => console.log(`  ok   ${msg}`);
const bad = (msg) => {
  console.log(`  FAIL ${msg}`);
  failures++;
};

// The four suites a publish must pass, and the file each lives in.
const SUITES = {
  "verify-crypto": "crypto-regression.yml",
  "verify-ci": "ci.yml",
  "verify-conformance": "conformance.yml",
  "verify-browser": "browser.yml",
};

/**
 * The block of text belonging to one top-level job.
 *
 * Jobs sit at two-space indent under `jobs:`; a job's own keys are indented
 * deeper. The block runs from the job header to the next two-space `name:` line
 * (the next job) or end of file.
 */
function jobBlock(src, job) {
  const lines = src.split("\n");
  const start = lines.findIndex((l) => new RegExp(`^  ${job}:\\s*$`).test(l));
  if (start === -1) return null;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    if (/^  \S/.test(lines[i])) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join("\n");
}

/** The job names in a `needs:`, whether written as `[a, b]` or a block list. */
function needsOf(block) {
  if (!block) return [];
  const inline = block.match(/^\s*needs:\s*\[([^\]]*)\]\s*$/m);
  if (inline) {
    return inline[1]
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  const scalar = block.match(/^\s*needs:\s*([A-Za-z0-9_-]+)\s*$/m);
  if (scalar) return [scalar[1]];
  const listHead = block.match(/^(\s*)needs:\s*$/m);
  if (listHead) {
    const after = block.slice(block.indexOf(listHead[0]) + listHead[0].length);
    const out = [];
    for (const line of after.split("\n").slice(1)) {
      const m = line.match(/^\s*-\s*([A-Za-z0-9_-]+)\s*$/);
      if (m) out.push(m[1]);
      else if (line.trim() !== "") break;
    }
    return out;
  }
  return [];
}

/** Every job the terminal job depends on, walked transitively. */
function ancestors(src, job, seen = new Set()) {
  for (const dep of needsOf(jobBlock(src, job))) {
    if (!seen.has(dep)) {
      seen.add(dep);
      ancestors(src, dep, seen);
    }
  }
  return seen;
}

// ---------------------------------------------------------------- the suites
//
// Each must be callable, or deploy/release cannot make it a prerequisite.
for (const [verifyJob, file] of Object.entries(SUITES)) {
  const src = readFileSync(join(WF, file), "utf8");
  if (/^\s{2}workflow_call:\s*$/m.test(src)) ok(`${file} is callable (workflow_call)`);
  else bad(`${file} has no workflow_call trigger, so it cannot gate a publish`);
}

// ---------------------------------------------------------------- deploy.yml
{
  const src = readFileSync(join(WF, "deploy.yml"), "utf8");

  // Each verify job calls the workflow it claims to.
  for (const [verifyJob, file] of Object.entries(SUITES)) {
    const block = jobBlock(src, verifyJob);
    if (block && new RegExp(`uses:\\s*\\./\\.github/workflows/${file.replace(".", "\\.")}`).test(block))
      ok(`deploy.yml ${verifyJob} calls ${file}`);
    else bad(`deploy.yml ${verifyJob} does not call ./.github/workflows/${file}`);
  }

  // The published job is `deploy`; it must reach every suite through needs.
  const chain = ancestors(src, "deploy");
  for (const verifyJob of Object.keys(SUITES)) {
    if (chain.has(verifyJob)) ok(`deploy waits for ${verifyJob}`);
    else bad(`deploy does not depend on ${verifyJob}; it could publish untested bytes`);
  }
  if (chain.has("build")) ok("deploy waits for build");
  else bad("deploy does not depend on build");
}

// ---------------------------------------------------------------- release.yml
{
  const src = readFileSync(join(WF, "release.yml"), "utf8");

  for (const [verifyJob, file] of Object.entries(SUITES)) {
    const block = jobBlock(src, verifyJob);
    if (block && new RegExp(`uses:\\s*\\./\\.github/workflows/${file.replace(".", "\\.")}`).test(block))
      ok(`release.yml ${verifyJob} calls ${file}`);
    else bad(`release.yml ${verifyJob} does not call ./.github/workflows/${file}`);
  }

  // The published job is `publish`; it must reach every suite through needs.
  const chain = ancestors(src, "publish");
  for (const verifyJob of Object.keys(SUITES)) {
    if (chain.has(verifyJob)) ok(`publish waits for ${verifyJob}`);
    else bad(`publish does not depend on ${verifyJob}; it could publish untested bytes`);
  }

  // preflight must gate the suites, so a lightweight tag or a changelog that
  // will not compose fails fast rather than after the matrix.
  const verifyNeedsPreflight = Object.keys(SUITES).every((j) =>
    needsOf(jobBlock(src, j)).includes("preflight")
  );
  if (verifyNeedsPreflight) ok("release verification runs after preflight (fast-fail preserved)");
  else bad("a release verify job does not need preflight; the fast-fail checks no longer run first");
}

// A manual offline candidate must never also publish the hosted release.
// Check the privileged path separately, including where its inputs came from.
{
  const src = readFileSync(join(WF, "release.yml"), "utf8");
  const offline = readFileSync(join(WF, "offline.yml"), "utf8");
  const preflight = jobBlock(src, "preflight") ?? "";
  const verify = jobBlock(src, "verify-offline") ?? "";
  const sign = jobBlock(src, "sign-offline") ?? "";
  const chain = ancestors(src, "sign-offline");
  const guard = "github.event_name == 'workflow_dispatch' && inputs.offline_candidate && github.ref_type == 'tag' && github.repository == '404SecNotFound/Keymaker-v2'";
  const condition = block => block?.match(/^    if: (.*)$/m)?.[1];
  const check = (condition, message) => (condition ? ok : bad)("offline signing: " + message);
  check(/^      offline_candidate:\n        description: [^\n]+\n        type: boolean\n        default: false$/m.test(src) &&
    [verify, sign].every(block => condition(block) === guard), "requires explicit manual dispatch on a release tag");
  check(src.includes("      offline_expected_commit:\n") &&
    preflight.includes("if: github.event_name == 'workflow_dispatch' && !inputs.offline_candidate && inputs.offline_expected_commit != ''") &&
    preflight.includes("if: github.event_name == 'workflow_dispatch' && inputs.offline_candidate\n") &&
    preflight.includes("id: offline_ref") &&
    !/^[ ]+continue-on-error:/m.test(preflight + "\n" + sign) &&
    !/^        if:/m.test(sign) &&
    preflight.includes('node offline/candidate.mjs start "$TAG" "$EXPECTED_COMMIT" "$REVISION" >> "$GITHUB_OUTPUT"') &&
    preflight.includes("offline_annotation: ${{ steps.offline_ref.outputs.annotation }}") &&
    [preflight, sign].every(block => block.includes("EXPECTED_COMMIT: ${{ inputs.offline_expected_commit }}")) &&
    needsOf(sign).includes("preflight") &&
    sign.includes("ANNOTATION: ${{ needs.preflight.outputs.offline_annotation }}"),
    "binds both checks to the reviewed revision and carries the original annotation");
  check(preflight.includes("Leave existing tags intact.") && !/git (?:tag .*?-f|push .*?--force)/.test(preflight),
    "stops on a lightweight tag without suggesting its replacement");
  check(sign.includes('node-version: "^24.15.0"') && sign.includes("run: node --version") &&
    (offline.match(/npm ci --engine-strict/g) ?? []).length === 2 &&
    (offline.match(/node: "\^22\.22\.2"/g) ?? []).length === 2 &&
    offline.includes('node: "^24.15.0"') && offline.includes('node-version: "^24.15.0"'),
    "offline builds and verification use supported Node ranges and strict installation");
  check(condition(jobBlock(src, "build")) === "github.event_name != 'workflow_dispatch' || !inputs.offline_candidate" &&
    ["sign", "publish"].every(job => ancestors(src, job).has("build") && !ancestors(src, job).has("sign-offline")),
    "manual candidate skips the hosted release chain");
  check(/^  workflow_call:$/m.test(offline) && /^    uses: \.\/\.github\/workflows\/offline\.yml$/m.test(verify) &&
    needsOf(verify).includes("preflight") && ["verify-offline", ...Object.keys(SUITES)].every(job => chain.has(job)),
    "waits for preflight, all suites and the offline browser workflow");
  check(/^    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n    env:/m.test(sign) &&
    !/upload-artifact|gh release|persist-credentials: true/.test(sign) &&
    /^          persist-credentials: false$/m.test(sign) && /^      - run: npm ci --engine-strict --ignore-scripts --no-audit --no-fund$/m.test(sign),
    "isolates credentials and leaves packages on the temporary runner");
  for (const leg of ["primary", "spaced", "alternate"]) {
    const name = "offline-" + leg;
    check(sign.includes("          name: " + name + "\n          path: copies/" + name + "\n"), "downloads " + name);
  }
  const expected = [
    'test "$(git rev-parse HEAD)" = "$REVISION"',
    'node offline/release.mjs stage copies "$REVISION" out',
    'node scripts/verify-manifest.mjs --files-only',
    'node offline/candidate.mjs confirm "$TAG" "$EXPECTED_COMMIT" "$REVISION" "$ANNOTATION"',
    'node scripts/sign-manifest.mjs',
    'node offline/release.mjs verify out "$REVISION" "$TAG"',
    'node offline/archive.mjs pack out "$REVISION" "$TAG" packages',
    'node offline/archive.mjs unpack "$archive" "$REVISION" "$TAG" "$digest" roundtrip',
    'diff -r out roundtrip',
    'sha256sum -c candidate.sha256',
    'subject-path: packages/keymaker-offline-${{ github.ref_name }}.tar',
    'node offline/archive.mjs recover "packages/keymaker-offline-$TAG.tar" "$REVISION" "$TAG" recovered',
    'diff -r out recovered',
    'sha256sum -c candidate.sha256',
  ];
  const lines = sign.split("\n").map(line => line.trim());
  let cursor = -1;
  check(expected.every(command => (cursor = lines.indexOf(command, cursor + 1)) !== -1) &&
    lines.filter(line => line.includes("sign-manifest.mjs")).length === 1 &&
    /^      - uses: actions\/attest-build-provenance@[0-9a-f]{40} /m.test(sign),
    "checks the candidate before signing, before attestation and after authenticated recovery");
}

// ---------------------------------------------------------------- reproduced
//
// The needs edges above prove the suites passed on this commit. They do not
// prove the bytes being signed are the bytes the suites built: each publisher
// signs what its own `build` job made, and no suite ever sees that. The sign
// job closes the gap by comparing that manifest with the ones ci.yml's
// reproducible-elsewhere legs uploaded (scripts/check-reproduced-manifest.mjs).
// This asserts the wiring: the legs upload under the prefix the sign jobs
// download, each sign job compares before it signs, and each publisher has the
// legs build the channel it publishes.
//
// To watch the control bite: delete the "The manifest being signed..." step
// from deploy.yml's sign job, or the `release-tag:` line from release.yml's
// verify-ci, and re-run.
{
  const ci = readFileSync(join(WF, "ci.yml"), "utf8");
  const legs = jobBlock(ci, "reproducible-elsewhere") ?? "";
  if (/^\s*name:\s*sums-\$\{\{ matrix\.id \}\}\s*$/m.test(legs))
    ok("ci.yml reproducible-elsewhere uploads each leg's manifest as sums-<leg>");
  else bad("ci.yml reproducible-elsewhere no longer uploads sums-<leg>; the sign jobs would find nothing to compare");
  if (/^\s*KEYMAKER_RELEASE_TAG:\s*\$\{\{ inputs\.release-tag \}\}\s*$/m.test(legs))
    ok("ci.yml reproducible-elsewhere builds the channel its caller names");
  else bad("ci.yml reproducible-elsewhere ignores inputs.release-tag; a release would be compared against a development build");
  if (/^\s{4}inputs:\s*\n(?:\s{6,}.*\n)*?\s{6}release-tag:\s*$/m.test(ci))
    ok("ci.yml declares the release-tag workflow_call input");
  else bad("ci.yml does not declare the release-tag workflow_call input");

  for (const [file, releaseTag] of [
    ["deploy.yml", null],
    ["release.yml", "${{ github.ref_name }}"],
  ]) {
    const src = readFileSync(join(WF, file), "utf8");
    const sign = jobBlock(src, "sign") ?? "";
    const download = sign.search(/^\s*pattern:\s*sums-\*\s*\n\s*path:\s*reproduced\s*$/m);
    const compare = sign.indexOf("node scripts/check-reproduced-manifest.mjs out/SHA256SUMS reproduced");
    const signing = sign.indexOf("node scripts/sign-manifest.mjs");
    if (download !== -1 && compare > download && signing > compare)
      ok(`${file} sign compares the reproduced manifests before it signs`);
    else bad(`${file} sign does not download sums-* and run check-reproduced-manifest.mjs before signing`);

    // Files are checked against the manifest *before* the signature exists,
    // so a tampered artifact is refused before it earns a logged signature.
    const filesFirst = sign.indexOf("node scripts/verify-manifest.mjs --files-only");
    if (filesFirst !== -1 && filesFirst < signing)
      ok(`${file} sign checks the files against the manifest before signing`);
    else bad(`${file} sign does not run verify-manifest.mjs --files-only before sign-manifest.mjs`);

    // The token-holding jobs refuse any ref but the one their signing
    // identity names: workflow_dispatch can otherwise run a branch's own copy
    // of this file with the signing token.
    const guard = file === "deploy.yml" ? "github.ref == 'refs/heads/main'" : "github.ref_type == 'tag'";
    for (const job of file === "deploy.yml" ? ["sign", "deploy"] : ["sign", "publish"]) {
      const block = jobBlock(src, job) ?? "";
      if (new RegExp(`^\\s*if:\\s*${guard.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*$`, "m").test(block))
        ok(`${file} ${job} runs only when ${guard}`);
      else bad(`${file} ${job} has no \`if: ${guard}\` guard; a dispatched branch could reach it`);
    }

    if (ancestors(src, "sign").has("verify-ci")) ok(`${file} sign runs after verify-ci, whose manifests it reads`);
    else bad(`${file} sign does not wait for verify-ci, so the manifests it compares may not exist yet`);

    const passed = (jobBlock(src, "verify-ci") ?? "").match(/^\s*release-tag:\s*(.*?)\s*$/m)?.[1] ?? null;
    if (passed === releaseTag)
      ok(`${file} has ci.yml build the ${releaseTag ? "release" : "development"} channel it publishes`);
    else
      bad(
        `${file} verify-ci passes release-tag ${JSON.stringify(passed)}, expected ${JSON.stringify(releaseTag)}; ` +
          "the legs would build a different channel from the one being signed"
      );
  }
}

// A release is cut from a commit that is already on main. The other preflight
// checks read the tag's name and kind; a tag on a branch commit passes all of
// them and brings that branch's copy of the workflow with it. To watch this
// bite, delete the "The tagged commit must be on main" step from release.yml.
{
  const src = readFileSync(join(WF, "release.yml"), "utf8");
  const preflight = jobBlock(src, "preflight") ?? "";
  const asks = /gh api "repos\/\$REPO\/compare\/main\.\.\.\$SHA" --jq '\.status'/.test(preflight);
  const sha = /^\s*SHA:\s*\$\{\{ github\.sha \}\}\s*$/m.test(preflight);
  const accepts = /^\s*behind\|identical\)/m.test(preflight);
  const refuses = /^\s*\*\)\s*\n(?:.*\n)*?\s*exit 1/m.test(preflight);
  if (asks && sha && accepts && refuses) ok("release.yml preflight refuses a tag whose commit is not on main");
  else bad("release.yml preflight does not check that the tagged commit is on main; a tag on a branch commit could be released");
}

// ---- No restored dependency cache where it could reach a signature ----
//
// actions/setup-node's `cache: npm` restores a cache written by whichever job
// saved that key first, and a job with no token can save it. A job that signs,
// attests, publishes or deploys, or whose output is the build those jobs ship
// or the rebuild compared against it, must start from the registry instead
// (REL-3 in the 2026-12-11 review). So in those jobs every setup-node step
// sets `package-manager-cache: false` and none sets `cache:`. Any job holding
// a write token, in any workflow, is held to the same rule.
//
// To watch the control bite: put `cache: npm` back under setup-node in the
// sign job of deploy.yml.
{
  const NO_CACHE = {
    "deploy.yml": ["build", "sign"],
    "release.yml": ["build", "sign", "publish", "sign-offline"],
    "ci.yml": ["reproducible", "reproducible-elsewhere"],
  };
  const { readdirSync } = await import("node:fs");
  const code = (block) => block.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const setupSteps = (block) =>
    code(block)
      .split(/\n(?=\s*- )/)
      .filter((step) => /uses:\s*actions\/setup-node@/.test(step));
  const jobsIn = (src) => [...src.matchAll(/^  ([A-Za-z0-9_-]+):\s*$/gm)].map((m) => m[1]);
  for (const file of readdirSync(WF).filter((f) => f.endsWith(".yml"))) {
    const src = readFileSync(join(WF, file), "utf8");
    for (const job of jobsIn(src)) {
      const block = jobBlock(src, job) ?? "";
      const writes = /^\s*(id-token|attestations|contents|pages|packages|actions):\s*write\s*$/m.test(code(block));
      const listed = (NO_CACHE[file] ?? []).includes(job);
      if (!writes && !listed) continue;
      const steps = setupSteps(block);
      if (listed && steps.length === 0) {
        bad(`${file} ${job}: expected a setup-node step to check, found none`);
        continue;
      }
      for (const step of steps) {
        const cached = /^\s*cache:/m.test(step);
        const off = /^\s*package-manager-cache:\s*false\s*$/m.test(step);
        if (!cached && off) ok(`${file} ${job}: setup-node restores no dependency cache`);
        else bad(`${file} ${job}: setup-node ${cached ? "restores the npm cache" : "does not set package-manager-cache: false"}`);
      }
    }
  }
}

if (failures > 0) {
  console.log(`\n${failures} check(s) failed: a publish path is not gated on its tests.`);
  process.exit(1);
}
console.log("\nAll checks passed: deployment and release both wait for every suite.");
