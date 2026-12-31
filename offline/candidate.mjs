// Read-only checks in the manual offline workflow. Keep the GitHub token
// scoped to these checks, separate from the signing step.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { isValidCommit } from "../scripts/pq-statement.mjs";
import { preflight } from "./preflight.mjs";

export function checkCandidate(args, run = execFileSync) {
  const [phase, tag, expected, revision, annotation] = args;
  assert.ok((phase === "start" && args.length === 4) ||
    (phase === "confirm" && args.length === 5 && isValidCommit(annotation)),
    "Expected start or confirm with the original annotation");
  assert.ok(isValidCommit(expected), "Supply the full reviewed commit in offline_expected_commit");
  assert.ok(revision === expected, "Workflow revision differs from reviewed commit");
  const head = run("git", ["rev-parse", "HEAD"], {encoding:"utf8", timeout:10_000}).trim();
  assert.ok(head === expected, "Checkout differs from reviewed commit");

  // Repeat the complete operator check, including the final read of the ref.
  const current = preflight(tag, expected, run);
  if (phase === "confirm") {
    assert.ok(current.annotation === annotation, "Tag annotation changed since preflight");
  }
  return current.annotation;
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const annotation = checkCandidate(process.argv.slice(2));
  // The only workflow output is the validated 40-character object ID.
  if (process.argv[2] === "start") console.log("annotation=" + annotation);
}
