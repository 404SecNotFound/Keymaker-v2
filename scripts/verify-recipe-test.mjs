#!/usr/bin/env node
/**
 * Execute docs/VERIFYING.md's mirroring recipe against a local copy of `out/`.
 *
 * The recipe was `wget -r`, and it did not work. A crawler follows links, and a
 * deployment contains files nothing links to, the error page, the service
 * worker, and the router payloads the app fetches at runtime. On the build this
 * was written against, **23 of 58 manifest entries were unreachable that way**,
 * so the documented procedure reported a third of an honest deployment as
 * FAILED. A verification step that cries wolf is worse than none: the first
 * thing it teaches is to ignore it.
 *
 * It is replaced by reading the manifest and fetching exactly what it names,
 * and this runs that block rather than a re-typed copy of it — the same reason
 * reference/recovery_test.py executes RECOVERY.md. The one substitution is the
 * base URL, which points at a local server here instead of the live site; the
 * fetch loop and the `sha256sum -c` line are the document's, verbatim.
 *
 * Not covered: the signature half. `out/` carries no SHA256SUMS.sigstore —
 * that is produced by the deploy workflow — so the bundle fetch in the first
 * block is expected to fail here and is tolerated, and the cosign block between
 * the two is not run (it needs cosign, the network and a real bundle). What this
 * pins is the file list and the hashes, which is the half that silently broke.
 *
 * ## Hostile manifests
 *
 * The recipe is for the case where the serving origin is not trusted, and that
 * origin writes SHA256SUMS. Every line of it becomes a path `curl -o` writes
 * to, so a manifest naming `../../.bashrc` or an absolute path made the recipe
 * overwrite a file outside `site/`, and `sha256sum -c` printed OK for it
 * because the same origin chose the hash. The cases below run the document's
 * blocks, with the cosign block skipped, against a local server that serves
 * such a manifest, and assert for each one that the recipe fails, that nothing
 * was written outside the working folder, and that the entry was not written
 * at all. Skipping cosign is deliberate: a path check that only worked because
 * the signature step rejected the manifest first would fail against a site
 * that signs its own manifest, which is a case VERIFYING.md describes.
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const PORT = 8123;

let failures = 0;
function check(ok, label, detail = "") {
  console.log(`  ${ok ? "ok  " : "FAIL"} ${label}${ok || !detail ? "" : ` — ${detail}`}`);
  if (!ok) failures++;
}

const doc = readFileSync(join(ROOT, "docs", "VERIFYING.md"), "utf8");

/** The one fenced bash block in the document containing `needle`, and where it sits. */
function bashBlock(needle) {
  const blocks = [...doc.matchAll(/```bash\n([\s\S]*?)```/g)];
  const found = blocks.filter((m) => m[1].includes(needle));
  if (found.length !== 1) {
    console.error(`expected exactly one bash block containing ${JSON.stringify(needle)}, found ${found.length}`);
    process.exit(1);
  }
  return { text: found[0][1], at: found[0].index };
}

const fetchBlock = bashBlock("BASE=https://");
const cosignBlock = bashBlock("cosign verify-blob");
const sumsBlock = bashBlock("sha256sum -c SHA256SUMS");
const block = sumsBlock.text;

check(!/wget\s+-r/.test(block), "the recipe no longer crawls the site with wget -r",
      "wget -r cannot reach files nothing links to");
check(block.includes("SHA256SUMS"), "the recipe reads the manifest");
check(fetchBlock.at < cosignBlock.at && cosignBlock.at < sumsBlock.at,
      "the signature is checked after the manifest is fetched and before any path from it is used",
      "docs/VERIFYING.md must order the blocks: fetch the manifest, cosign verify-blob, then the file loop");

/** The document's blocks as one script, with only the base URL redirected. */
function recipe(port) {
  return fetchBlock.text.replace(/^BASE=.*$/m, `BASE=http://127.0.0.1:${port}`) + "\n" + block;
}

/**
 * Run bash and collect its output. Asynchronous on purpose: the hostile cases
 * serve from this very process, which a blocking spawnSync would deadlock.
 */
function runBash(args, { cwd, stdin }) {
  return new Promise((resolve) => {
    const child = spawn("bash", args, { cwd, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (status) => resolve({ status, stdout, stderr }));
    child.stdin.end(stdin);
  });
}

const server = spawn("node", [join(ROOT, "scripts", "static-server.mjs"), join(ROOT, "out"), String(PORT)],
                     { stdio: "ignore" });
await new Promise((r) => setTimeout(r, 1500));

const work = mkdtempSync(join(tmpdir(), "keym-recipe-"));
try {
  const run = await runBash(["-c", recipe(PORT)], { cwd: work });
  const okLines = (run.stdout.match(/: OK$/gm) || []).length;
  const manifest = readFileSync(join(ROOT, "out", "SHA256SUMS"), "utf8").trim().split("\n").length;

  check(run.status === 0,
        "the documented recipe reproduces the deployment and verifies clean",
        `exit ${run.status}: ${(run.stderr || "").split("\n").filter((l) => !l.includes("sigstore")).slice(-3).join(" | ")}`);
  check(okLines === manifest,
        `all ${manifest} manifest entries were fetched and matched`,
        `${okLines} of ${manifest} reported OK`);
} finally {
  server.kill();
  rmSync(work, { recursive: true, force: true });
}

// ---- Hostile manifests ----

const BODY = "PWNED\n";
const HASH = createHash("sha256").update(BODY).digest("hex");

/** Every file under `dir`, relative to it, sorted. */
function files(dir) {
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    if (statSync(join(dir, name)).isDirectory()) out.push(...files(join(dir, name)).map((f) => join(name, f)));
    else out.push(name);
  }
  return out;
}

/**
 * Serve `manifest` as SHA256SUMS and BODY for every other path, then run the
 * document's blocks (no cosign) in `<sandbox>/work`. `victim/` is empty
 * beforehand and sits beside `work/`, so an absolute path or a `../../` that
 * escapes lands somewhere this function can see.
 *
 * With `interactive`, the script is fed to a shell the way pasting it into a
 * terminal would, and the check is that the shell is still there afterwards
 * with a failing status, rather than closed by an `exit`.
 */
async function hostile(label, manifest, { interactive = false } = {}) {
  const sandbox = mkdtempSync(join(tmpdir(), "keym-hostile-"));
  const cwd = join(sandbox, "work");
  mkdirSync(cwd);
  mkdirSync(join(sandbox, "victim"));
  const bytes = typeof manifest === "function" ? manifest({ sandbox }) : manifest;
  const srv = createServer((req, res) => {
    const path = decodeURIComponent(new URL(req.url, "http://x").pathname);
    if (path.endsWith("/SHA256SUMS")) res.writeHead(200).end(bytes);
    else if (path.endsWith("/SHA256SUMS.sigstore")) res.writeHead(404).end("no");
    else res.writeHead(200).end(BODY);
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  try {
    const script = recipe(srv.address().port);
    const run = interactive
      ? await runBash(["--norc", "--noprofile", "-i"], { cwd, stdin: `${script}\necho "SHELL-STILL-ALIVE status=$?"\n` })
      : await runBash(["-c", script], { cwd, stdin: "" });
    // Everything the run left behind, minus the one folder it is allowed to use.
    const outside = files(sandbox).filter((f) => !f.startsWith(join("work", "site") + "/"));
    const inside = files(join(cwd, "site")).filter((f) => f !== "SHA256SUMS" && f !== "SHA256SUMS.sigstore");
    const problems = [];
    if (interactive) {
      if (!run.stdout.includes("SHELL-STILL-ALIVE status=1")) {
        problems.push(`the shell did not survive the refusal with status 1 (stdout ${JSON.stringify(run.stdout.slice(-80))})`);
      }
    } else if (run.status === 0) {
      problems.push("exit 0");
    }
    if (outside.length) problems.push(`wrote outside site/: ${outside.join(", ")}`);
    if (inside.length) problems.push(`fetched before refusing: ${inside.join(", ")}`);
    check(problems.length === 0, `${label}: refused, nothing written`, problems.join("; "));
  } finally {
    srv.close();
    rmSync(sandbox, { recursive: true, force: true });
  }
}

const line = (path, hash = HASH) => `${hash}  ${path}\n`;
const honest = line("index.html");

console.log("\nHostile manifests");
await hostile("a ../ traversal", honest + line("../../pwned-traversal.txt"));
await hostile("a traversal in the middle of a path", honest + line("a/../../../pwned-middle.txt"));
await hostile("an absolute path", ({ sandbox }) => honest + line(join(sandbox, "victim", "pwned-abs.txt")));
await hostile("an absolute path to a dotfile", ({ sandbox }) => honest + line(join(sandbox, "victim", ".ssh", "authorized_keys")));
await hostile("a leading dash", honest + line("-pwned-dash.txt"));
await hostile("a line with no hash", honest + "../../pwned-malformed.txt\n");
await hostile("a line with one space", honest + `${HASH} pwned-one-space.txt\n`);
await hostile("a line with a short hash", honest + line("pwned-short.txt", HASH.slice(1)));
await hostile("a line with an upper-case hash", honest + line("pwned-upper.txt", HASH.toUpperCase()));
await hostile("an empty path", honest + `${HASH}  \n`);
await hostile("a blank line", honest + "\n" + line("pwned-blank.txt"));
await hostile("a backslash path", honest + line("..\\..\\pwned-backslash.txt"));
await hostile("a carriage return", honest + `${HASH}  pwned-cr.txt\r\n`);
await hostile("a tab in the path", honest + `${HASH}  pwned\ttab.txt\n`);
await hostile("a space in the path", honest + line("pwned space.txt"));
await hostile("a leading-dot component", honest + line(".bashrc"));
await hostile("a dot component", honest + line("./pwned-dot.txt"));
await hostile("an entry naming the manifest itself", honest + line("SHA256SUMS"));
await hostile("an entry naming the manifest in another case", honest + line("sha256sums"));
await hostile("an entry naming the signature", honest + line("SHA256SUMS.sigstore"));
await hostile("a refusal pasted into an interactive shell", honest + line("../../pwned-interactive.txt"), { interactive: true });

console.log(failures === 0
  ? "\nVERIFYING.md's mirroring recipe works against a real build and refuses a hostile manifest."
  : `\n${failures} check(s) FAILED.`);
process.exit(failures === 0 ? 0 : 1);
