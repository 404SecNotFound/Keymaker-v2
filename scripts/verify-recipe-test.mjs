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
 *
 * Each refusal is also checked to be the thing that stopped the recipe: its
 * message is on stderr and sha256sum never ran, so a refusal that quietly
 * returned success, or a later failure that merely exits non-zero, does not pass.
 * Directories are counted as well as files, because `curl --create-dirs` makes
 * them before it rejects a URL. Two cases break the recipe's own tools instead of
 * the manifest: a check that cannot run must refuse, and a manifest rewritten
 * while the loop runs must not change what the loop reads.
 */
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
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
function runBash(args, { cwd, stdin, env = process.env }) {
  return new Promise((resolve) => {
    const child = spawn("bash", args, { cwd, env, stdio: ["pipe", "pipe", "pipe"] });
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

/**
 * Every file and directory under `dir`, relative to it, sorted. Directories end
 * in a slash. `curl --create-dirs` makes directories even when it then rejects
 * the URL, so a check of files alone would miss a write outside `site/`.
 */
function entries(dir) {
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    if (statSync(join(dir, name)).isDirectory()) {
      out.push(`${name}/`, ...entries(join(dir, name)).map((e) => join(name, e)));
    } else {
      out.push(name);
    }
  }
  return out;
}

const SWAP_ENTRIES = 150;
const REAL_CURL = spawnSync("sh", ["-c", "command -v curl"], { encoding: "utf8" }).stdout.trim();

/**
 * Serve `manifest` as SHA256SUMS and BODY for every other path, then run the
 * document's blocks (no cosign) in `<sandbox>/work`. `victim/` is empty
 * beforehand and sits beside `work/`, so an absolute path or a `../../` that
 * escapes lands somewhere this function can see.
 *
 * With `interactive`, the script is fed to a shell the way pasting it into a
 * terminal would, and the check is that the shell is still there afterwards
 * with a failing status, rather than closed by an `exit`.
 *
 * `broken` names programs the recipe depends on that are replaced by a stub
 * which fails with status 2, the way `grep` reports an error, to show the
 * recipe refuses rather than fetches when a check cannot run.
 *
 * `swap`, a manifest, is written over the live SHA256SUMS by a `curl` wrapper
 * the first time the recipe fetches a file. That stands in for anything that
 * rewrites the manifest while the loop runs (on Windows a name ending in a dot
 * is the manifest itself), without emulating Windows. The recipe must carry on
 * with the manifest it checked.
 */
async function scenario(label, manifest, { interactive = false, broken = [], swap = null } = {}) {
  const sandbox = mkdtempSync(join(tmpdir(), "keym-hostile-"));
  const cwd = join(sandbox, "work");
  const bin = join(sandbox, "bin");
  mkdirSync(cwd);
  mkdirSync(bin);
  mkdirSync(join(sandbox, "victim"));
  for (const name of broken) writeFileSync(join(bin, name), "#!/bin/sh\nexit 2\n", { mode: 0o755 });
  if (swap !== null) {
    writeFileSync(join(sandbox, "swap.txt"), swap);
    writeFileSync(join(bin, "curl"), [
      "#!/bin/sh",
      "prev=",
      'for a in "$@"; do',
      '  if [ "$prev" = -o ] && [ "$a" != SHA256SUMS ] && [ "$a" != SHA256SUMS.sigstore ] && [ ! -e "$SWAPPED" ]; then',
      '    : > "$SWAPPED"; cat "$SWAP_SRC" > SHA256SUMS',
      "  fi",
      '  prev=$a',
      "done",
      'exec "$REAL_CURL" "$@"',
      "",
    ].join("\n"), { mode: 0o755 });
  }
  const env = {
    ...process.env,
    PATH: `${bin}:${process.env.PATH}`,
    SWAPPED: join(sandbox, "swapped"),
    SWAP_SRC: join(sandbox, "swap.txt"),
    REAL_CURL,
  };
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
      ? await runBash(["--norc", "--noprofile", "-i"], { cwd, env, stdin: `${script}\necho "SHELL-STILL-ALIVE status=$?"\n` })
      : await runBash(["-c", script], { cwd, env, stdin: "" });
    // Everything the run left behind, minus what the sandbox started with and
    // the one folder the recipe is allowed to use.
    const started = ["bin/", "swap.txt", "swapped", "victim/", "work/", "work/site/"];
    const outside = entries(sandbox).filter(
      (e) => !started.includes(e) && !e.startsWith("bin/") && !e.startsWith(join("work", "site") + "/"));
    const inside = entries(join(cwd, "site")).filter((e) => e !== "SHA256SUMS" && e !== "SHA256SUMS.sigstore");
    const problems = [];
    if (outside.length) problems.push(`wrote outside site/: ${outside.join(", ")}`);
    if (swap !== null) {
      const files = inside.filter((e) => !e.endsWith("/"));
      if (files.length !== SWAP_ENTRIES) problems.push(`fetched ${files.length} of the ${SWAP_ENTRIES} entries it had checked`);
      check(problems.length === 0, `${label}: the loop kept to the manifest it checked`, problems.join("; "));
      return;
    }
    const output = `${run.stdout}${run.stderr}`;
    if (interactive) {
      if (!run.stdout.includes("SHELL-STILL-ALIVE status=1")) {
        problems.push(`the shell did not survive the refusal with status 1 (stdout ${JSON.stringify(run.stdout.slice(-80))})`);
      }
    } else if (run.status === 0) {
      problems.push("exit 0");
    }
    // The refusal has to be what stopped it, not a later failure that happens to
    // exit non-zero: it says so, and sha256sum never ran.
    if (!output.includes("refusing:")) problems.push("no `refusing:` message");
    if (/: OK|: FAILED|sha256sum:/.test(output)) problems.push(`sha256sum ran (${JSON.stringify(output.match(/.*(?:: OK|: FAILED|sha256sum:).*/)[0].slice(0, 60))})`);
    if (inside.length) problems.push(`fetched or created before refusing: ${inside.join(", ")}`);
    check(problems.length === 0, `${label}: refused, nothing written`, problems.join("; "));
  } finally {
    srv.close();
    rmSync(sandbox, { recursive: true, force: true });
  }
}

const line = (path, hash = HASH) => `${hash}  ${path}\n`;
const honest = line("index.html");
const nul = "\0";

console.log("\nHostile manifests");
await scenario("a ../ traversal", honest + line("../../pwned-traversal.txt"));
await scenario("a traversal in the middle of a path", honest + line("a/../../../pwned-middle.txt"));
await scenario("an absolute path", ({ sandbox }) => honest + line(join(sandbox, "victim", "pwned-abs.txt")));
await scenario("an absolute path to a dotfile", ({ sandbox }) => honest + line(join(sandbox, "victim", ".ssh", "authorized_keys")));
await scenario("junk in front of an otherwise valid line", ({ sandbox }) => honest + `${join(sandbox, "victim", "x")}${HASH}  ok.txt\n`);
await scenario("a leading dash", honest + line("-pwned-dash.txt"));
await scenario("a line with no hash", honest + "../../pwned-malformed.txt\n");
await scenario("a line with one space", honest + `${HASH} pwned-one-space.txt\n`);
await scenario("a line with a short hash", honest + line("pwned-short.txt", HASH.slice(1)));
await scenario("a line with an upper-case hash", honest + line("pwned-upper.txt", HASH.toUpperCase()));
await scenario("an empty path", honest + `${HASH}  \n`);
await scenario("a blank line", honest + "\n" + line("pwned-blank.txt"));
await scenario("a backslash path", honest + line("..\\..\\pwned-backslash.txt"));
await scenario("a carriage return", honest + `${HASH}  pwned-cr.txt\r\n`);
await scenario("a tab in the path", honest + `${HASH}  pwned\ttab.txt\n`);
await scenario("a space in the path", honest + line("pwned space.txt"));
await scenario("a colon, as in a Windows drive", honest + line("C:/pwned"));
await scenario("a colon inside a name", honest + line("pwned:stream.txt"));
await scenario("a leading-dot component", honest + line(".bashrc"));
await scenario("a dot component", honest + line("./pwned-dot.txt"));
await scenario("a trailing-dot name", honest + line("pwned-trailing."));
await scenario("a trailing-dot directory", honest + line("a./pwned-trailing.txt"));
await scenario("an entry naming the manifest itself", honest + line("SHA256SUMS"));
await scenario("an entry naming the manifest in another case", honest + line("sha256sums"));
await scenario("an entry naming the manifest with a trailing dot", honest + line("SHA256SUMS."));
await scenario("an entry naming the signature", honest + line("SHA256SUMS.sigstore"));
await scenario("two entries joined by a NUL", honest + `${HASH}  zz${nul}${HASH}  yy\n`);
await scenario("a NUL inside a name", honest + `${HASH}  zz${nul}yy\n`);
await scenario("a NUL before a traversal", honest + `${HASH}  zz${nul}/../../pwned-nul.txt\n`);
// More than one bad line. The checks count bad lines and accept only zero, so a
// weakened comparison that tolerates one bad line, or exactly one, would pass
// every single-line case above and still let these through.
await scenario("two traversal lines", honest + line("../../pwned-two-a.txt") + line("../../pwned-two-b.txt"));
await scenario("three bad lines of different kinds", ({ sandbox }) =>
  honest + line("../../pwned-three-a.txt") + line(join(sandbox, "victim", "pwned-three-b.txt")) + line("-pwned-three-c.txt"));
await scenario("two lines naming the manifest and its signature", honest + line("SHA256SUMS") + line("SHA256SUMS.sigstore"));
await scenario("two lines naming the manifest in two spellings", honest + line("SHA256SUMS") + line("sha256sums"));
await scenario("a refusal pasted into an interactive shell", honest + line("../../pwned-interactive.txt"), { interactive: true });
// An honest manifest, with a check that cannot run: the fetch branch is reached
// only on positive evidence, so these must refuse, not fetch.
await scenario("a grep that fails with status 2", honest, { broken: ["grep"] });
await scenario("a cmp that fails with status 2", honest, { broken: ["cmp"] });

// The manifest rewritten while the loop runs. Long paths, so the input is much
// larger than a pipe buffer: a loop reading the live file would still be
// reading it after the swap.
const longEntries = Array.from({ length: SWAP_ENTRIES }, (_, i) =>
  line([`d${String(i).padStart(3, "0")}`, ...Array(4).fill(`c${i}${"x".repeat(190)}`)].join("/"))).join("");
await scenario("a manifest rewritten mid-loop", longEntries, { swap: line("../../pwned-swap.txt").repeat(4000) });

// ---- The tagged-release block runs the clone's verifier, not the archive's ----
//
// It once unpacked the tarball into the clone and then ran
// scripts/verify-manifest.mjs from the clone, so an archive member with that
// name replaced the verifier before it ran (REL-2 in the 2026-12-11 review).
// The block runs here verbatim apart from the two placeholder paths, against
// a stand-in clone whose verifier only prints the folder it was given, and an
// archive that carries an attacker's copy of that file.
{
  const releaseBlock = bashBlock("node scripts/verify-manifest.mjs \"$unpacked/").text;
  const run = (members) => {
    const work = mkdtempSync(join(tmpdir(), "keymaker-release-block-"));
    try {
      const clone = join(work, "clone");
      mkdirSync(join(clone, "scripts"), { recursive: true });
      writeFileSync(join(clone, "scripts", "verify-manifest.mjs"), 'console.log("GENUINE " + process.argv[2]);\n');
      const src = join(work, "src");
      mkdirSync(join(src, "keymaker-v2.0.0"), { recursive: true });
      writeFileSync(join(src, "keymaker-v2.0.0", "index.html"), "<!doctype html>");
      mkdirSync(join(src, "scripts"), { recursive: true });
      writeFileSync(join(src, "scripts", "verify-manifest.mjs"), 'console.log("ATTACKER");\n');
      spawnSync("tar", ["-czf", join(work, "keymaker-v2.0.0.tar.gz"), ...members], { cwd: src });
      const script = releaseBlock
        .replaceAll("/path/to/your/clone", clone)
        .replaceAll("/path/to/keymaker-v2.0.0.tar.gz", join(work, "keymaker-v2.0.0.tar.gz"));
      const r = spawnSync("bash", ["-c", script], { cwd: work, encoding: "utf8" });
      const cloneVerifier = readFileSync(join(clone, "scripts", "verify-manifest.mjs"), "utf8");
      return { status: r.status, out: r.stdout + r.stderr, cloneIntact: cloneVerifier.includes("GENUINE") };
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  };
  const tarLines = releaseBlock.split("\n").filter((l) => /\btar\b/.test(l));
  check(tarLines.length === 1 && tarLines[0].includes('-C "$unpacked"') && /unpacked=\$\(mktemp -d\)/.test(releaseBlock),
    "the release block extracts only into its own new folder", releaseBlock);
  const honest = run(["keymaker-v2.0.0"]);
  check(honest.status === 0 && /GENUINE \S+\/keymaker-v2\.0\.0\b/.test(honest.out),
    "the release block runs the clone's verifier on the unpacked folder", honest.out);
  const hostile = run(["keymaker-v2.0.0", "scripts"]);
  check(!hostile.out.includes("ATTACKER") && hostile.cloneIntact,
    "an archive carrying scripts/verify-manifest.mjs cannot replace the verifier", hostile.out);
  check(hostile.status !== 0, "an archive with a second top-level entry is refused", hostile.out);
}

console.log(failures === 0
  ? "\nVERIFYING.md's mirroring recipe works against a real build and refuses a hostile manifest."
  : `\n${failures} check(s) FAILED.`);
process.exit(failures === 0 ? 0 : 1);
