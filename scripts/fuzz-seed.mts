/**
 * Seeding for the fuzzers, so `scripts/stress.mjs` can drive them with fresh
 * cases and still replay any one of them exactly.
 *
 * With no environment set, everything here is the identity: `seedFor(c)` is
 * `c`, `count(n)` is `n`, `RANDOM_ONLY` is false, and `announce`/`finish`
 * print nothing. Each fuzzer therefore draws the same cases, makes the same
 * assertions and prints the same lines as it did before this file existed.
 *
 *   KEYMAKER_FUZZ_SEED         unsigned 32-bit decimal; mixes into every
 *                              hard-coded generator seed
 *   KEYMAKER_FUZZ_SCALE        multiplies every random loop count (default 1)
 *   KEYMAKER_FUZZ_RANDOM_ONLY  1 skips the deterministic sweeps, which a seed
 *                              does not change and which pass 1 already ran
 *
 * When a seed is set, every random input is fed to a running SHA-256 through
 * `record`, and `finish` prints the count and the digest. Two runs with the
 * same seed must print the same line; the stress driver checks that before it
 * trusts a replay command it prints.
 */
import { createHash } from "node:crypto";

function readSeed(): number | null {
  const raw = process.env.KEYMAKER_FUZZ_SEED;
  if (raw === undefined || raw === "") return null;
  if (!/^\d+$/.test(raw) || Number(raw) > 0xffffffff) {
    console.error(`KEYMAKER_FUZZ_SEED must be an unsigned 32-bit decimal, got ${JSON.stringify(raw)}`);
    process.exit(2);
  }
  return Number(raw);
}

function readScale(): number {
  const raw = process.env.KEYMAKER_FUZZ_SCALE;
  if (raw === undefined || raw === "") return 1;
  const v = Number(raw);
  if (!Number.isFinite(v) || v <= 0) {
    console.error(`KEYMAKER_FUZZ_SCALE must be a positive number, got ${JSON.stringify(raw)}`);
    process.exit(2);
  }
  return v;
}

export const SEED: number | null = readSeed();
export const SCALE: number = readScale();
const ro = process.env.KEYMAKER_FUZZ_RANDOM_ONLY;
export const RANDOM_ONLY: boolean = ro !== undefined && ro !== "" && ro !== "0";

/** MurmurHash3's 32-bit finaliser: every input bit reaches every output bit. */
function fmix32(h: number): number {
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return h >>> 0;
}

/** The generator seed to use in place of the hard-coded constant `c`. */
export function seedFor(c: number): number {
  if (SEED === null) return c;
  return fmix32((SEED ^ c) >>> 0) || c;
}

/** A random loop's iteration count, scaled. */
export function count(n: number): number {
  return Math.max(1, Math.round(n * SCALE));
}

const hash = createHash("sha256");
let cases = 0;
const len = Buffer.alloc(4);

/** One drawn input, folded into the run's digest as its length then its bytes. */
export function record(x: Uint8Array | string): void {
  if (SEED === null) return;
  const bytes = typeof x === "string" ? Buffer.from(x, "utf16le") : x;
  len.writeUInt32BE(bytes.length >>> 0, 0);
  hash.update(len);
  hash.update(bytes);
  cases++;
}

/** The first line of a seeded run: what it is, and how to get it again. */
export function announce(script: string): void {
  if (SEED === null) {
    // A scale or a random-only switch with no seed still changes what the
    // suite checks, so a stray variable must not pass in silence.
    if (RANDOM_ONLY || SCALE !== 1) {
      console.log(`stress-seed none scale ${SCALE} mode ${RANDOM_ONLY ? "random-only" : "full"} (KEYMAKER_FUZZ_* set without a seed)`);
    }
    return;
  }
  const env = [`KEYMAKER_FUZZ_SEED=${SEED}`];
  if (RANDOM_ONLY) env.push("KEYMAKER_FUZZ_RANDOM_ONLY=1");
  if (SCALE !== 1) env.push(`KEYMAKER_FUZZ_SCALE=${SCALE}`);
  console.log(
    `stress-seed ${SEED} scale ${SCALE} mode ${RANDOM_ONLY ? "random-only" : "full"}` +
      `\n  replay: ${env.join(" ")} npm run ${script}`
  );
}

/** The last line of a seeded run: how many inputs were drawn, and which. */
export function finish(): void {
  if (SEED === null) return;
  console.log(`stress-digest cases=${cases} sha256=${hash.digest("hex")}`);
}
