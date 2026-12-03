#!/usr/bin/env node
/**
 * Stress run: the fuzzers and the two differentials, with fresh seeded cases
 * until a deadline, every one of them replayable from the seed printed first.
 *
 *   npm run test:stress                         10 minutes, random seed
 *   npm run test:stress -- --seed 7 --duration 1h
 *   npm run test:stress -- --seed 7 --quick --rounds 1     what CI runs
 *   npm run test:stress -- --help
 *
 * What one run does, in order:
 *
 *   0. Replay check. Each selected suite builds a small set of cases twice
 *      from one seed and once from another. The two builds from one seed must
 *      draw the same cases and the other seed must draw different ones, or a
 *      replay command printed below would not reproduce its failure. It goes
 *      through the same code the real rounds use, not a copy of it.
 *   1. Pass 1 (skipped by --quick): each suite exactly as CI runs it.
 *      It always completes, even past the duration.
 *   2. Seeded rounds until the deadline, one child process at a time, each
 *      with its own seed derived from the master seed, the suite and the round
 *      number. The fuzzers skip their deterministic sweeps here (pass 1 ran
 *      those, and a seed does not change them) and scale up their random ones.
 *
 * The duration is a soft budget: a round starts only if its expected time
 * fits in what is left, and a round that has started is allowed to finish.
 * A duration-bound run replays each round exactly but not how many rounds a
 * machine fits in; --rounds N runs exactly N rounds of each suite and replays
 * exactly.
 *
 * Exit codes: 0 pass; 1 a test failed, the replay check failed, or a child
 * was stopped by the watchdog; 2 a usage error or a missing dependency; 130
 * interrupted.
 *
 * Node built-ins only, so it runs before anything is bundled.
 */
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomInt } from "node:crypto";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ALL_PHASES = ["fuzz", "fuzz2", "fuzz3", "properties", "containers"];
const FUZZERS = new Set(["fuzz", "fuzz2", "fuzz3"]);

/**
 * Share of the seeded time each suite gets. The two Python differentials get
 * more than a fuzzer each because they are the only phases that put both
 * implementations on the same generated input.
 */
const WEIGHT = { fuzz: 0.15, fuzz2: 0.15, fuzz3: 0.15, properties: 0.3, containers: 0.25 };
/**
 * KEYMAKER_FUZZ_SCALE for a seeded round, chosen so a round takes about 25 to
 * 30 seconds on a 4-core machine. Measured with random-only rounds:
 *
 *   fuzz   scale 1: 27.9s, scale 2: 55.7s (each blob can reach a real KDF)
 *   fuzz2  scale 100: 7.4s, 500: 14.0s, 1500: 28.1s (about 6s is fixed:
 *          building the three-slot container and the determinism loop)
 *   fuzz3  scale 50: 1.0s, 1000: 6.2s, 5000: 25.1s, plus about 17s for
 *          the slot-table mutations, which are capped and do not scale
 *   properties at 2000 cases a property: 24.2s
 *   containers at 20000 cases: 24.8s
 *
 * The estimates below are the same measurements; after one round of a suite
 * the scheduler uses what that round actually took.
 */
const FUZZ_SCALE = { fuzz: 1, fuzz2: 1500, fuzz3: 5000 };
const PROPERTY_CASES = 2000;
const CONTAINER_CASES = 20000;
/** Expected seconds for a seeded round until one has been measured. */
const ROUND_ESTIMATE_S = { fuzz: 28, fuzz2: 28, fuzz3: 42, properties: 24, containers: 25 };
/** The replay check's small rounds. */
const CHECK_SCALE = 0.05;
const CHECK_PROPERTY_CASES = 50;
const CHECK_CONTAINER_CASES = 100;
/** The Python differentials: script, seed and case-count variables, npm script. */
const PY_SUITES = {
  properties: {
    script: "reference/properties_test.py", seedVar: "KEYMAKER_PROPERTY_SEED", casesVar: "KEYMAKER_PROPERTY_CASES",
    cases: PROPERTY_CASES, checkCases: CHECK_PROPERTY_CASES, npm: "test:properties", what: `${PROPERTY_CASES} cases a property`,
  },
  containers: {
    script: "reference/containers_test.py", seedVar: "KEYMAKER_CONTAINER_SEED", casesVar: "KEYMAKER_CONTAINER_CASES",
    cases: CONTAINER_CASES, checkCases: CHECK_CONTAINER_CASES, npm: "test:containers", what: `${CONTAINER_CASES} cases`,
  },
};
const pyCheckReplay = (phase, seed) => {
  const s = PY_SUITES[phase];
  return `${s.seedVar}=${seed} ${s.casesVar}=${s.checkCases} python3 ${s.script} --digest`;
};

/** FAIL lines echoed live per child; a broken invariant can print hundreds. */
const ECHO_FAIL_MAX = 20;
/** Child output kept per run: the first lines, and a tail that always holds
 *  the digest and the summary. A broken invariant at a high scale can print
 *  millions of lines, and the driver must outlive it to report it. */
const KEEP_HEAD_LINES = 2000;
const KEEP_TAIL_LINES = 200;
const WATCHDOG_MIN_S = 300;
const WATCHDOG_FACTOR = 10;
const PASS1_LIMIT_S = 15 * 60;

const USAGE = `Usage: npm run test:stress -- [options]
       node scripts/stress.mjs [options]

Drives the fuzzers, the property tests and the container differential with
fresh seeded cases until a
deadline. Every round prints the command that replays it exactly.

Options:
  --seed N         master seed, an unsigned 32-bit decimal (default: random)
  --duration D     soft time budget with a unit: 90s, 10m, 2h (default: 10m)
  --phases LIST    comma-separated subset of: ${ALL_PHASES.join(",")}
                   (default: all five)
  --quick          skip pass 1, the suites as CI runs them
  --rounds N       exactly N seeded rounds of each suite, ignoring the
                   duration; fully deterministic (CI uses this)
  --keep-going     report every failure instead of stopping at the first
  --verbose        echo every line the children print
  --help           show this text

Environment (a flag wins over its variable):
  KEYMAKER_STRESS_SEED       as --seed
  KEYMAKER_STRESS_DURATION   as --duration

Exit codes: 0 pass, 1 a test or the replay check failed or a child hung,
2 usage error or missing dependency, 130 interrupted.`;

// ---------------------------------------------------------------- arguments

function usageError(msg) {
  console.error(`stress: ${msg}\nRun with --help for usage.`);
  process.exit(2);
}

function parseSeed(raw, where) {
  if (!/^\d+$/.test(raw) || Number(raw) > 0xffffffff) {
    usageError(`${where} must be an unsigned 32-bit decimal (0 to 4294967295), got ${JSON.stringify(raw)}`);
  }
  return Number(raw);
}

function parseDuration(raw, where) {
  const m = /^(\d+(?:\.\d+)?)(s|m|h)$/.exec(raw);
  if (!m || Number(m[1]) <= 0) {
    usageError(`${where} needs a positive number and a unit, s, m or h (for example 90s, 10m, 2h), got ${JSON.stringify(raw)}`);
  }
  return { text: raw, ms: Number(m[1]) * { s: 1e3, m: 60e3, h: 3600e3 }[m[2]] };
}

function parseArgs(argv) {
  const o = { seed: null, duration: null, phases: null, quick: false, rounds: null, keepGoing: false, verbose: false };
  const valueOf = (i, name) => {
    const a = argv[i];
    const eq = a.indexOf("=");
    if (eq !== -1) return [a.slice(eq + 1), i];
    if (i + 1 >= argv.length || argv[i + 1].startsWith("--")) usageError(`${name} needs a value`);
    return [argv[i + 1], i + 1];
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const name = a.split("=")[0];
    let v;
    switch (name) {
      case "--help":
      case "-h":
        console.log(USAGE);
        process.exit(0);
        break;
      case "--seed":
        [v, i] = valueOf(i, name);
        o.seed = parseSeed(v, "--seed");
        break;
      case "--duration":
        [v, i] = valueOf(i, name);
        o.duration = parseDuration(v, "--duration");
        break;
      case "--phases": {
        [v, i] = valueOf(i, name);
        const asked = v.split(",").map((s) => s.trim()).filter(Boolean);
        const unknown = asked.filter((p) => !ALL_PHASES.includes(p));
        if (unknown.length || asked.length === 0) {
          usageError(`--phases takes a comma-separated subset of ${ALL_PHASES.join(",")}, got ${JSON.stringify(v)}`);
        }
        o.phases = ALL_PHASES.filter((p) => asked.includes(p));
        break;
      }
      case "--rounds":
        [v, i] = valueOf(i, name);
        if (!/^\d+$/.test(v) || Number(v) > 1e6) usageError(`--rounds takes a whole number, got ${JSON.stringify(v)}`);
        o.rounds = Number(v);
        break;
      case "--quick":
      case "--keep-going":
      case "--verbose":
        if (a.includes("=")) usageError(`${name} takes no value`);
        if (name === "--quick") o.quick = true;
        else if (name === "--keep-going") o.keepGoing = true;
        else o.verbose = true;
        break;
      default:
        usageError(`unknown argument ${JSON.stringify(a)}`);
    }
  }
  const env = process.env;
  if (o.seed === null && env.KEYMAKER_STRESS_SEED) o.seed = parseSeed(env.KEYMAKER_STRESS_SEED, "KEYMAKER_STRESS_SEED");
  if (o.duration === null && env.KEYMAKER_STRESS_DURATION) {
    o.duration = parseDuration(env.KEYMAKER_STRESS_DURATION, "KEYMAKER_STRESS_DURATION");
  }
  if (o.seed === null) o.seed = randomInt(0, 2 ** 32);
  if (o.duration === null) o.duration = parseDuration("10m", "default");
  if (o.phases === null) o.phases = ALL_PHASES.slice();
  return o;
}

// ------------------------------------------------------------------ helpers

/** A round's seed: SHA-256 of "master:phase:round", first four bytes, never 0. */
function derive(master, phase, round) {
  const h = createHash("sha256").update(`${master}:${phase}:${round}`).digest();
  return h.readUInt32BE(0) || 1;
}

function fmtDur(ms) {
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)}s`;
  const total = Math.round(s);
  if (total < 3600) return `${Math.floor(total / 60)}m${String(total % 60).padStart(2, "0")}s`;
  return `${Math.floor(total / 3600)}h${String(Math.floor((total % 3600) / 60)).padStart(2, "0")}m`;
}

function fmtClock(ms) {
  const total = Math.floor(ms / 1000);
  return `${String(Math.floor(total / 60)).padStart(3, " ")}m${String(total % 60).padStart(2, "0")}s`;
}

const num = (n) => n.toLocaleString("en-US");

function quiet(cmd, args) {
  const r = spawnSync(cmd, args, { cwd: ROOT, encoding: "utf8" });
  return r.status === 0 ? r.stdout.trim() : null;
}

/** The environment every child starts from: ours, minus anything that would
 *  change which cases a suite draws behind the driver's back. */
function baseEnv() {
  const env = { ...process.env };
  for (const k of Object.keys(env)) {
    if (k.startsWith("KEYMAKER_FUZZ_") || k.startsWith("KEYMAKER_PROPERTY_") || k.startsWith("KEYMAKER_CONTAINER_") || k === "PYTHONHASHSEED") {
      delete env[k];
    }
  }
  env.PYTHONUNBUFFERED = "1";
  return env;
}

// ------------------------------------------------------------- the children

/** The child running now, so SIGINT can stop its whole process group. */
let current = null;

/**
 * Run one suite in its own process group and wait for it. `detached` makes
 * the child a group leader, so the watchdog and SIGINT reach the bundler,
 * the bridge and Python's own children too, not only the first process.
 */
function runChild({ cmd, args, env, limitMs, verbose }) {
  return new Promise((resolve) => {
    const started = Date.now();
    const child = spawn(cmd, args, { cwd: ROOT, env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
    const head = [];
    const tail = [];
    const keep = (line) => {
      if (head.length < KEEP_HEAD_LINES) head.push(line);
      else {
        tail.push(line);
        if (tail.length > KEEP_TAIL_LINES) tail.shift();
      }
    };
    let failsSeen = 0;
    let timedOut = false;
    const state = { child, interrupted: false };
    current = state;

    const take = (stream) => {
      let buf = "";
      stream.setEncoding("utf8");
      stream.on("data", (chunk) => {
        buf += chunk;
        let nl;
        while ((nl = buf.indexOf("\n")) !== -1) {
          const line = buf.slice(0, nl).replace(/\r$/, "");
          buf = buf.slice(nl + 1);
          keep(line);
          if (verbose) console.log(`      | ${line}`);
          else if (/FAIL/.test(line) && ++failsSeen <= ECHO_FAIL_MAX) console.log(`      ${line.trim()}`);
        }
      });
      stream.on("end", () => {
        if (buf) keep(buf);
      });
    };
    take(child.stdout);
    take(child.stderr);

    const killGroup = (sig) => {
      try {
        process.kill(-child.pid, sig);
      } catch {
        /* already gone */
      }
    };
    const timer = setTimeout(() => {
      timedOut = true;
      killGroup("SIGKILL");
    }, limitMs);
    state.killGroup = killGroup;

    child.on("error", (e) => {
      keep(`stress: could not start ${cmd}: ${e.message}`);
    });
    // Once the suite itself has exited nothing in its group has work left, and
    // a straggler holding a pipe open would otherwise keep "close" waiting.
    child.on("exit", () => killGroup("SIGKILL"));
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      // Anything the child left behind in its group goes with it.
      killGroup("SIGKILL");
      current = null;
      if (failsSeen > ECHO_FAIL_MAX) {
        console.log(`      ... and ${num(failsSeen - ECHO_FAIL_MAX)} more FAIL lines (replay the round to see them all)`);
      }
      resolve({ code, signal, timedOut, interrupted: state.interrupted, ms: Date.now() - started, lines: head.concat(tail), failsSeen });
    });
  });
}

/** The lines worth showing for a failure: FAIL lines and the detail under them. */
function failLines(lines) {
  const out = [];
  for (let i = 0; i < lines.length && out.length < 10; i++) {
    if (!/FAIL/.test(lines[i])) continue;
    out.push(lines[i].trim());
    for (let j = i + 1; j < lines.length && out.length < 10 && /^ {8,}\S/.test(lines[j]); j++) {
      out.push(lines[j].trim());
      i = j;
    }
  }
  if (out.length) return out;
  return lines.filter((l) => l.trim()).slice(-10).map((l) => l.trim());
}

function parseDigest(lines) {
  for (const l of lines) {
    const m = /^stress-digest cases=(\d+) sha256=([0-9a-f]{64})$/.exec(l.trim());
    if (m) return { cases: Number(m[1]), sha: m[2] };
  }
  return null;
}

function parseCount(lines, re) {
  for (const l of lines) {
    const m = re.exec(l);
    if (m) return Number(m[1]);
  }
  return null;
}

// ---------------------------------------------------------------- the run

const opt = parseArgs(process.argv.slice(2));
const runStart = Date.now();
const deadline = runStart + opt.duration.ms;

function wholeRunReplay() {
  const parts = ["npm run test:stress --", `--seed ${opt.seed}`];
  if (opt.rounds !== null) parts.push(`--rounds ${opt.rounds}`);
  else parts.push(`--duration ${opt.duration.text}`);
  if (opt.phases.length !== ALL_PHASES.length) parts.push(`--phases ${opt.phases.join(",")}`);
  if (opt.quick) parts.push("--quick");
  if (opt.keepGoing) parts.push("--keep-going");
  return parts.join(" ");
}
const replayNote =
  opt.rounds === null
    ? "    (each round replays exactly; how many rounds fit depends on the machine, so add --rounds N for an exact replay)"
    : null;

// Banner, first, so even a run that dies in preflight has printed its seed.
const gitHead = quiet("git", ["rev-parse", "--short", "HEAD"]);
const commit = gitHead
  ? `${gitHead}${quiet("git", ["status", "--porcelain"]) ? " with local changes" : ""}`
  : "unknown (not a git checkout)";
{
  const nodeV = process.version;
  const pyV = (quiet("python3", ["--version"]) || "python3 not found").replace(/^Python /, "");
  console.log("Keymaker stress run");
  console.log(`  seed      ${opt.seed}`);
  console.log(`  replay    ${wholeRunReplay()}`);
  if (opt.rounds !== null) {
    console.log(`  rounds    ${opt.rounds} seeded round${opt.rounds === 1 ? "" : "s"} of each suite (duration ignored; fully deterministic)`);
  } else {
    console.log(`  duration  ${opt.duration.text} (a soft budget: a started round finishes, and pass 1 always completes)`);
  }
  console.log(`  phases    ${opt.phases.join(", ")}${opt.quick ? " (--quick: no pass 1)" : ""}`);
  console.log(`  node      ${nodeV}    python ${pyV}`);
  console.log(`  commit    ${commit}`);
}

// Preflight: exit 2 with the exact fix rather than fail a round for it.
// Every phase needs esbuild: the fuzzers are bundled with it, and the property
// tests reach the TypeScript through reference/bridge.mjs, which is too.
try {
  await import("esbuild");
} catch {
  console.error("stress: esbuild is not installed, and every suite here is bundled with it.\n  Fix: npm ci");
  process.exit(2);
}
if (opt.phases.some((p) => p in PY_SUITES)) {
  const r = spawnSync("python3", ["-c", "import cryptography, argon2"], { cwd: ROOT, encoding: "utf8" });
  if (r.status !== 0) {
    const why = r.error ? "python3 was not found" : "the Python reference's dependencies are missing";
    console.error(`stress: ${why}, and the Python differentials need them.\n  Fix: pip install -r reference/requirements.txt`);
    process.exit(2);
  }
}

// ------------------------------------------------------------ bookkeeping

const failures = [];
let roundsDone = 0;
let casesDone = 0;
let running = null; // { what, seed } for the interrupt message
const spent = Object.fromEntries(opt.phases.map((p) => [p, 0]));
const lastMs = {};
const roundNo = Object.fromEntries(opt.phases.map((p) => [p, 0]));

function npmScript(phase) {
  return phase in PY_SUITES ? PY_SUITES[phase].npm : `test:${phase}`;
}

function childFor(phase, env) {
  if (FUZZERS.has(phase)) return { cmd: process.execPath, args: ["scripts/keymaker-test.mjs", phase], env };
  return { cmd: "python3", args: [PY_SUITES[phase].script], env };
}

function progress(label, phase, seed, ok, ms, extra) {
  const seedTxt = seed === null ? "".padEnd(16) : `seed ${String(seed).padEnd(11)}`;
  console.log(
    `  [${fmtClock(Date.now() - runStart)}] ${phase.padEnd(10)} ${label.padEnd(9)} ${seedTxt} ` +
      `${ok ? "ok  " : "FAIL"} ${fmtDur(ms).padStart(7)}${extra ? "  " + extra : ""}`
  );
}

/** Some checks are time limits, and those depend on the machine, not the seed. */
const TIMING_NOTE =
  "The replay draws the same inputs. A check that is a time limit can still pass on replay if the machine was busy; report it either way.";

/** Print a failure in the shape the design fixed, and remember it. */
function reportFailure({ head, lines, replay, note }) {
  console.log("");
  console.log(head);
  for (const l of lines) console.log(`      ${l}`);
  if (note) console.log(`      ${note}`);
  console.log("  Replay exactly these cases:");
  console.log(`    ${replay}`);
  console.log("  Replay the whole run:");
  console.log(`    ${wholeRunReplay()}`);
  if (replayNote) console.log(replayNote);
  console.log("");
}

function finishRun() {
  const elapsed = fmtDur(Date.now() - runStart);
  if (failures.length) {
    const f = failures[0];
    const more = failures.length > 1 ? ` (+${failures.length - 1} more)` : "";
    console.log(`FAIL  seed ${opt.seed}, ${f.where} after ${f.after}${more}. Replay: ${f.replay}`);
    process.exit(1);
  }
  console.log(
    `PASS  seed ${opt.seed}, ${elapsed}, ${opt.phases.length} phase${opt.phases.length === 1 ? "" : "s"}, ` +
      `${num(roundsDone)} round${roundsDone === 1 ? "" : "s"}, ${num(casesDone)} generated cases, commit ${commit}`
  );
  process.exit(0);
}

function failed(entry) {
  failures.push({ ...entry, after: fmtDur(Date.now() - runStart) });
  if (!opt.keepGoing) finishRun();
}

// The children are detached, so nothing but this process stops them. Whatever
// way the driver leaves, the running suite's whole group goes first.
process.on("exit", () => {
  if (current) current.killGroup("SIGKILL");
});

// SIGINT, SIGTERM or SIGHUP: stop the child's whole group, say how far the run
// got, exit 130. A second signal does not wait for the child to tidy up.
let interrupting = false;
const onStop = () => {
  if (interrupting) {
    if (current) current.killGroup("SIGKILL");
    process.exit(130);
  }
  interrupting = true;
  const cur = current;
  const done = () => {
    console.log("");
    console.log(
      `INTERRUPTED  seed ${opt.seed} after ${fmtDur(Date.now() - runStart)}` +
        (running ? ` during ${running.what}` : "") +
        `; ${num(roundsDone)} seeded round${roundsDone === 1 ? "" : "s"} passed, ${num(casesDone)} generated cases` +
        (failures.length ? `, ${failures.length} failure${failures.length === 1 ? "" : "s"} reported above` : "") +
        "."
    );
    console.log(`  Replay the whole run:\n    ${wholeRunReplay()}`);
    process.exit(130);
  };
  if (!cur) return done();
  cur.interrupted = true;
  // SIGINT first so Python runs its finally blocks (the bridge's temp
  // directory); anything still alive a moment later is killed outright.
  cur.killGroup("SIGINT");
  const hard = setTimeout(() => cur.killGroup("SIGKILL"), 3000);
  cur.child.once("close", () => {
    clearTimeout(hard);
    done();
  });
};
for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(sig, onStop);

async function run(phase, label, seed, env, limitMs, what) {
  running = { what: `${what}${seed === null ? "" : ` (seed ${seed})`}` };
  const c = childFor(phase, env);
  const r = await runChild({ ...c, limitMs, verbose: opt.verbose });
  running = null;
  if (r.interrupted) await new Promise(() => {}); // the SIGINT handler exits
  return r;
}

const env0 = baseEnv();

// ---------------------------------------------------------- 0. replay check

console.log("\nReplay check: seed A twice must draw the same cases (A1, A2), seed B different ones");
for (const phase of opt.phases) {
  const A = derive(opt.seed, "check", 0);
  const B = derive(opt.seed, "check", 1);
  const digests = [];
  for (const [tag, seed] of [["A1", A], ["A2", A], ["B", B]]) {
    let env;
    let c;
    if (FUZZERS.has(phase)) {
      env = { ...env0, KEYMAKER_FUZZ_SEED: String(seed), KEYMAKER_FUZZ_RANDOM_ONLY: "1", KEYMAKER_FUZZ_SCALE: String(CHECK_SCALE) };
    } else {
      env = { ...env0, [PY_SUITES[phase].seedVar]: String(seed), [PY_SUITES[phase].casesVar]: String(PY_SUITES[phase].checkCases) };
    }
    const replay = FUZZERS.has(phase)
      ? `KEYMAKER_FUZZ_SEED=${seed} KEYMAKER_FUZZ_RANDOM_ONLY=1 KEYMAKER_FUZZ_SCALE=${CHECK_SCALE} npm run ${npmScript(phase)}`
      : pyCheckReplay(phase, seed);
    running = { what: `the replay check of ${phase} (seed ${seed})` };
    if (FUZZERS.has(phase)) {
      c = childFor(phase, env);
    } else {
      c = { cmd: "python3", args: [PY_SUITES[phase].script, "--digest"], env };
    }
    const r = await runChild({ ...c, limitMs: WATCHDOG_MIN_S * 1000, verbose: opt.verbose });
    running = null;
    if (r.interrupted) await new Promise(() => {});
    let d = null;
    if (FUZZERS.has(phase)) d = parseDigest(r.lines);
    else {
      const hex = r.lines.map((l) => l.trim()).find((l) => /^[0-9a-f]{64}$/.test(l));
      if (hex) d = { cases: null, sha: hex };
    }
    const ok = r.code === 0 && !r.timedOut && d !== null;
    progress(`check ${tag}`, phase, seed, ok, r.ms, d ? `sha256 ${d.sha.slice(0, 12)}${d.cases !== null ? `  ${num(d.cases)} cases` : ""}` : "");
    if (!ok) {
      const why = r.timedOut
        ? `did not finish in ${WATCHDOG_MIN_S}s`
        : r.code !== 0
          ? `exit ${r.code ?? r.signal}`
          : "printed no case digest, so its cases cannot be compared";
      reportFailure({
        head: `FAIL  replay check  ${phase}  seed ${seed}  ${fmtDur(r.ms)}  ${why}`,
        lines: failLines(r.lines),
        replay,
      });
      failed({ where: `the replay check of ${phase} (seed ${seed})`, replay });
      digests.push(null);
      continue;
    }
    digests.push(d.sha);
  }
  const [a1, a2, b] = digests;
  if (a1 && a2 && a1 !== a2) {
    const replay = FUZZERS.has(phase)
      ? `KEYMAKER_FUZZ_SEED=${A} KEYMAKER_FUZZ_RANDOM_ONLY=1 KEYMAKER_FUZZ_SCALE=${CHECK_SCALE} npm run ${npmScript(phase)}`
      : pyCheckReplay(phase, A);
    reportFailure({
      head: `FAIL  replay check  ${phase}  seed ${A} gave two different case sequences (sha256 ${a1.slice(0, 16)} then ${a2.slice(0, 16)})`,
      lines: [
        "Something draws from outside the seeded generator, so no replay command this run prints would",
        "reproduce the failure it names. Run the command below twice and compare the digests.",
      ],
      replay,
    });
    failed({ where: `the replay check of ${phase}`, replay });
  } else if ((a1 ?? a2) && b && (a1 ?? a2) === b) {
    const replay = FUZZERS.has(phase)
      ? `KEYMAKER_FUZZ_SEED=${B} KEYMAKER_FUZZ_RANDOM_ONLY=1 KEYMAKER_FUZZ_SCALE=${CHECK_SCALE} npm run ${npmScript(phase)}`
      : pyCheckReplay(phase, B);
    reportFailure({
      head: `FAIL  replay check  ${phase}  seeds A and B gave the same cases (seeds ${A} and ${B}, sha256 ${b.slice(0, 16)})`,
      lines: [
        A === B
          ? "derive() gave both the same seed, so every round of a suite would get one seed and test the same cases."
          : "The seed is not reaching the generator, so every round would test the same cases.",
      ],
      replay,
    });
    failed({ where: `the replay check of ${phase}`, replay });
  }
}

// ------------------------------------------------------------------ 1. pass 1

if (!opt.quick) {
  console.log("\nPass 1: the suites as CI runs them (always completes, even past the duration)");
  for (const phase of opt.phases) {
    const py = PY_SUITES[phase];
    const seed = py ? derive(opt.seed, phase, 0) : null;
    const env = py ? { ...env0, [py.seedVar]: String(seed) } : env0;
    const replay = py ? `${py.seedVar}=${seed} npm run ${py.npm}` : `npm run ${npmScript(phase)}`;
    const r = await run(phase, "pass 1", seed, env, PASS1_LIMIT_S * 1000, `pass 1 of ${phase}`);
    const n = py ? parseCount(r.lines, /held over (\d+) cases/) : parseCount(r.lines, /^(\d+) assertions passed/);
    // Exit 0 alone is not a pass: the suite must also have printed its
    // summary, and no FAIL line.
    const silent = r.code === 0 && !r.timedOut && (n === null || r.failsSeen > 0);
    const ok = r.code === 0 && !r.timedOut && !silent;
    progress("pass 1", phase, seed, ok, r.ms, n !== null ? `${num(n)} ${py ? "cases" : "assertions"}` : "");
    if (!ok) {
      if (r.timedOut) {
        reportFailure({
          head: `FAIL  ${phase} pass 1 did not finish in ${PASS1_LIMIT_S}s`,
          lines: failLines(r.lines),
          replay,
        });
      } else {
        reportFailure({
          head: `FAIL  pass 1  ${phase} (the suite as CI runs it)${seed !== null ? `  seed ${seed}` : ""}  ${fmtDur(r.ms)}  ${
            silent ? (r.failsSeen > 0 ? "exit 0 with a FAIL line" : "exit 0 without its summary line") : `exit ${r.code ?? r.signal}`
          }`,
          lines: failLines(r.lines),
          replay,
        });
      }
      failed({ where: `${phase} pass 1`, replay });
    }
  }
  if (opt.rounds === null && Date.now() > deadline) {
    console.log(`  pass 1 ran past the ${opt.duration.text} budget by ${fmtDur(Date.now() - deadline)}, so no seeded rounds fit`);
  }
}

// --------------------------------------------------------- 2. seeded rounds

function expectedMs(phase) {
  return lastMs[phase] ?? ROUND_ESTIMATE_S[phase] * 1000;
}

async function seededRound(phase) {
  const r0 = ++roundNo[phase];
  const seed = derive(opt.seed, phase, r0);
  let env;
  let replay;
  let what;
  if (FUZZERS.has(phase)) {
    const scale = FUZZ_SCALE[phase];
    env = { ...env0, KEYMAKER_FUZZ_SEED: String(seed), KEYMAKER_FUZZ_RANDOM_ONLY: "1", KEYMAKER_FUZZ_SCALE: String(scale) };
    replay = `KEYMAKER_FUZZ_SEED=${seed} KEYMAKER_FUZZ_RANDOM_ONLY=1 KEYMAKER_FUZZ_SCALE=${scale} npm run ${npmScript(phase)}`;
    what = `${phase} (random phases)`;
  } else {
    const py = PY_SUITES[phase];
    env = { ...env0, [py.seedVar]: String(seed), [py.casesVar]: String(py.cases) };
    replay = `${py.seedVar}=${seed} ${py.casesVar}=${py.cases} npm run ${py.npm}`;
    what = `${phase} (${py.what})`;
  }
  const limitS = Math.max(WATCHDOG_FACTOR * (expectedMs(phase) / 1000), WATCHDOG_MIN_S);
  const r = await run(phase, `round ${r0}`, seed, env, limitS * 1000, `${phase} round ${r0}`);
  spent[phase] += r.ms;

  let cases = null;
  let extra = "";
  if (FUZZERS.has(phase)) {
    const d = parseDigest(r.lines);
    if (d) {
      cases = d.cases;
      extra = `${num(d.cases)} cases  sha256 ${d.sha.slice(0, 12)}`;
    }
  } else {
    cases = parseCount(r.lines, /held over (\d+) cases/);
    if (cases !== null) extra = `${num(cases)} cases`;
  }
  // Exit 0 alone is not a pass: the round must also have reported its cases
  // (a fuzzer its digest line, the property tests their count), and no FAIL
  // line. Otherwise a round that drew nothing would count.
  const silent = r.code === 0 && !r.timedOut && (cases === null || r.failsSeen > 0);
  const ok = r.code === 0 && !r.timedOut && !silent;
  progress(`round ${r0}`, phase, seed, ok, r.ms, extra);
  if (ok) {
    // Only a clean round is a measurement. A killed one would stretch the
    // next watchdog limit tenfold and starve the suite of its share.
    lastMs[phase] = r.ms;
    roundsDone++;
    casesDone += cases;
    return;
  }
  if (r.timedOut) {
    reportFailure({
      head: `FAIL  ${phase} round ${r0} did not finish in ${Math.round(limitS)}s  seed ${seed}`,
      lines: failLines(r.lines),
      replay,
    });
  } else {
    reportFailure({
      head: `FAIL  round ${r0}  ${what}  seed ${seed}  ${fmtDur(r.ms)}  ${
        silent ? (r.failsSeen > 0 ? "exit 0 with a FAIL line" : "exit 0 without reporting its cases") : `exit ${r.code ?? r.signal}`
      }`,
      lines: failLines(r.lines),
      replay,
      note: TIMING_NOTE,
    });
  }
  failed({ where: `${phase} round ${r0} (seed ${seed})`, replay });
}

if (opt.rounds !== null) {
  if (opt.rounds > 0) console.log(`\nSeeded rounds: ${opt.rounds} of each suite`);
  for (let r = 0; r < opt.rounds; r++) {
    for (const phase of opt.phases) await seededRound(phase);
  }
} else {
  console.log(`\nSeeded rounds until the deadline (${fmtDur(Math.max(0, deadline - Date.now()))} left)`);
  for (;;) {
    const left = deadline - Date.now();
    const fits = opt.phases.filter((p) => expectedMs(p) <= left);
    if (!fits.length) break;
    fits.sort((a, b) => spent[a] / WEIGHT[a] - spent[b] / WEIGHT[b]);
    await seededRound(fits[0]);
  }
  const over = Date.now() - deadline;
  console.log(
    over > 0
      ? `  stopped ${fmtDur(over)} past the ${opt.duration.text} budget (a started round always finishes)`
      : `  stopped ${fmtDur(-over)} before the ${opt.duration.text} budget: no suite's next round was expected to fit`
  );
}

console.log("");
finishRun();
