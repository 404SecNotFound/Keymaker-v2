// Read-only operator check, run from a reviewed checkout before a manual
// candidate. Only public metadata is read. Never run code from the tag.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { isValidCommit, isValidTag } from "../scripts/pq-statement.mjs";
import { version } from "./gates.mjs";
import { repository } from "./release.mjs";

function github(run, path, ...args) {
  try {
    return run("gh", [
      "api", "--hostname", "github.com", "--method", "GET", "repos/" + repository + "/" + path, ...args,
    ], { stdio:["ignore","pipe","pipe"], timeout:30_000, maxBuffer:1024 * 1024 });
  } catch {
    throw Error("Cannot read " + path + " from GitHub. Check gh access and the requested ref.");
  }
}

export function preflight(tag, revision, run = execFileSync) {
  const get = (...args) => github(run, ...args);
  assert.ok(isValidTag(tag) && tag === "v" + version, "Expected the reviewed checkout's version tag");
  assert.ok(isValidCommit(revision), "Expected an independent full commit SHA");
  const json = path => JSON.parse(new TextDecoder("utf-8", {fatal:true}).decode(get(path)));
  function tagObject() {
    const ref = json("git/ref/tags/" + tag);
    assert.ok(ref?.ref === "refs/tags/" + tag && ref.object?.type === "tag" &&
      isValidCommit(ref.object.sha), "Expected an annotated release tag");
    return ref.object.sha;
  }
  const annotation = tagObject();
  const target = json("git/tags/" + annotation);
  assert.ok(target?.tag === tag && target.sha === annotation && target.object?.type === "commit" &&
    target.object.sha === revision, "Tag does not point directly to the expected commit");
  const status = get("compare/main..." + revision + "?per_page=1", "--jq", ".status").toString().trim();
  assert.ok(status === "identical" || status === "behind", "Commit not confirmed on main");

  // Compare the actual workflow bytes, including manual inputs and publication
  // conditions. A tag with the expected version can predate candidate mode.
  for (const path of [".github/workflows/release.yml", ".github/workflows/offline.yml", "package.json"]) {
    const local = readFileSync(new URL("../" + path, import.meta.url));
    const remote = get("contents/" + path + "?ref=" + revision, "-H", "Accept: application/vnd.github.raw+json");
    assert.ok(local.equals(remote), path + " differs from the reviewed checkout");
  }
  assert.ok(tagObject() === annotation, "Tag changed during the check");
  return {repository, tag, revision, annotation, status};
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const args = process.argv.slice(2);
    if (args.length !== 2) throw Error("Usage: node offline/preflight.mjs TAG EXPECTED_COMMIT");
    // Run the existing gate against the trusted local workflows. Its checks
    // include the manual opt-in and the separation from hosted publication.
    const gate = fileURLToPath(new URL("../scripts/release-gate-test.mjs", import.meta.url));
    execFileSync(process.execPath, [gate], {stdio:["ignore","pipe","inherit"], timeout:30_000});
    const result = preflight(args[0], args[1]);
    console.log("Tag and workflow checks passed. No signing or publication requested.", result);
  } catch (error) {
    console.error("Stop before dispatch.", error.message);
    process.exitCode = 1;
  }
}
