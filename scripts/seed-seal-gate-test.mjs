#!/usr/bin/env node
/**
 * Seed Phrase mode's seal gate: a phrase whose BIP-39 checksum does not match
 * holds the Encrypt button until the person confirms that exact phrase, and a
 * phrase whose checksum has not been computed yet holds it too.
 *
 * Drives the pure rule (esbuild bundles the React-free module), and the real
 * checksum from src/lib/bip39.ts, so the "valid" and "mismatch" cases below are
 * BIP-39's own verdict on real phrases rather than flags made up here.
 *
 * Controls, each run by hand and recorded in the PR: make `seedSealBlocked`
 * pass "unconfirmed" and the mismatch cases fail by name; drop the
 * `checksum.phrase !== phrase` comparison and the stale-verdict cases fail;
 * drop the `confirmedPhrase === phrase` comparison and the "confirmation
 * belongs to one phrase" cases fail.
 */
import esbuild from "esbuild";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";

const HERE = dirname(fileURLToPath(import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "seed-seal-"));
async function load(name) {
  const out = join(dir, `${name}.mjs`);
  await esbuild.build({
    entryPoints: [join(HERE, "..", "src", "lib", `${name}.ts`)],
    bundle: true,
    format: "esm",
    platform: "node",
    outfile: out,
    logLevel: "silent",
  });
  return import(pathToFileURL(out).href);
}
const { seedSealState, seedSealBlocked } = await load("seed-seal-gate");
const { validateBip39, readSeedQR, toStandardSeedQR, seedPickerOptions, bip39Completions } = await load("bip39");

let failed = 0;
const ok = (cond, msg) => {
  if (!cond) { console.error("FAIL:", msg); failed++; }
  else console.log("ok   ", msg);
};

// BIP-39's own test vectors (Trezor's vectors.json, English). Nothing here is a wallet.
const VALID = "legal winner thank year wave sausage worth useful legal winner thank yellow";
// Every word on the list; the last word swapped for another listed word.
const MISMATCH = VALID.replace(/yellow$/, "year");
// Two words swapped: the transcription error a checksum exists to catch.
const SWAPPED = "winner legal thank year wave sausage worth useful legal winner thank yellow";

const verdict = async (phrase) => ({ phrase, valid: (await validateBip39(phrase)).valid });

// The authority first: the vectors are what this file says they are.
ok((await verdict(VALID)).valid === true, "the valid vector passes BIP-39's checksum");
ok((await verdict(MISMATCH)).valid === false, "the edited vector fails BIP-39's checksum");
ok((await verdict(SWAPPED)).valid === false, "the swapped vector fails BIP-39's checksum");

// Incomplete: no phrase until every cell holds a listed word.
ok(seedSealState(null, null, null) === "incomplete", "no phrase is incomplete");
ok(seedSealState("", null, null) === "incomplete", "an empty phrase is incomplete");
ok(seedSealBlocked("incomplete") === true, "incomplete holds the button");

// Checking: the button is held until the verdict is for this phrase.
ok(seedSealState(VALID, null, null) === "checking", "no verdict yet is checking");
ok(seedSealBlocked("checking") === true, "checking holds the button");
const validVerdict = await verdict(VALID);
ok(seedSealState(MISMATCH, validVerdict, null) === "checking",
   "a valid verdict for other words is not read for this phrase (stale verdict)");
ok(seedSealBlocked(seedSealState(MISMATCH, validVerdict, null)) === true,
   "a stale valid verdict does not release the button");

// Valid.
ok(seedSealState(VALID, validVerdict, null) === "valid", "a matching checksum is valid");
ok(seedSealBlocked("valid") === false, "a matching checksum releases the button");
ok(seedSealState(VALID, validVerdict, null, true) === "unconfirmed", "Compact needs a comparison even with a generated checksum");
ok(seedSealBlocked(seedSealState(VALID, validVerdict, SWAPPED, true)), "other words cannot confirm a Compact import");
ok(seedSealState(VALID, validVerdict, VALID, true) === "confirmed", "the exact Compact phrase can be confirmed");
ok(seedSealState(VALID, null, VALID, true) === "checking", "Compact still waits for the current checksum");

// Mismatch: held until confirmed.
for (const [name, phrase] of [["an edited last word", MISMATCH], ["two words swapped", SWAPPED]]) {
  const v = await verdict(phrase);
  ok(seedSealState(phrase, v, null) === "unconfirmed", `${name}: mismatch is unconfirmed`);
  ok(seedSealBlocked(seedSealState(phrase, v, null)) === true, `${name}: mismatch holds the button`);
  ok(seedSealState(phrase, v, phrase) === "confirmed", `${name}: confirmed for this phrase`);
  ok(seedSealBlocked(seedSealState(phrase, v, phrase)) === false, `${name}: confirmation releases the button`);
}

// A confirmation belongs to one phrase.
const swappedVerdict = await verdict(SWAPPED);
ok(seedSealState(SWAPPED, swappedVerdict, MISMATCH) === "unconfirmed",
   "a confirmation given for other words does not carry over");
ok(seedSealBlocked(seedSealState(SWAPPED, swappedVerdict, MISMATCH)) === true,
   "a carried-over confirmation does not release the button");

// Public BIP-39 examples, including the first and last English indices.
const ascii = value => new TextEncoder().encode(value);
for (const [byte, phrase] of [
  [0, "abandon ".repeat(11) + "about"],
  [0x7f, VALID],
  [0xff, "zoo ".repeat(11) + "wrong"],
]) {
  const digits = toStandardSeedQR(phrase.split(" "));
  const result = await readSeedQR(ascii(digits), "standard");
  ok(result.words?.join(" ") === phrase, "Standard round trip for " + byte);
}
const zero = "0000".repeat(11) + "0003";
ok((await readSeedQR(ascii(zero), "standard")).words?.[11] === "about", "keep all leading zeroes");
for (const invalid of [
  "", "0".repeat(48), zero.slice(4), zero + "0000", zero + "\n", zero + "\0",
  "2048" + zero.slice(4), "9999" + zero.slice(4), " 000" + zero.slice(4),
  "000+" + zero.slice(4), "０" + zero.slice(1), "0x00" + zero.slice(4),
]) {
  ok(!!(await readSeedQR(ascii(invalid), "standard")).error, "invalid Standard payload refused");
}
for (const size of [0, 15, 17, 20, 24, 28, 31, 33, 48]) {
  ok(!!(await readSeedQR(new Uint8Array(size), "compact")).error, "reject Compact length " + size);
}
for (const size of [16, 32]) {
  const sample = new Uint8Array(size).fill(0xff);
  const r = await readSeedQR(sample, "compact");
  const last = size === 16 ? "wrong" : "vote";
  ok(r.words?.join(" ") === "zoo ".repeat(size * 3 / 4 - 1) + last, "Compact all-ones example " + size);
  ok(sample.every(b => b === 0xff), "caller still owns the input");
}

// Hold the actual views given to WebCrypto. A digest failure must wipe the
// same packed entropy buffer as a successful or mismatched checksum.
const original = crypto.subtle.digest;
for (const fault of [false, true]) {
  let packed, answer;
  crypto.subtle.digest = async function (algorithm, data) {
    packed = new Uint8Array(data.buffer);
    if (fault) throw new Error("synthetic digest failure");
    const bytes = await original.call(this, algorithm, data);
    answer = new Uint8Array(bytes);
    return bytes;
  };
  let threw = false;
  try {
    await readSeedQR(ascii(toStandardSeedQR(VALID.split(" "))), "standard");
  } catch {
    threw = true;
  } finally {
    crypto.subtle.digest = original;
  }
  ok(threw === fault && packed?.every(b => b === 0), "packed entropy cleared, digest failure " + fault);
  if (!fault) ok(answer?.every(b => b === 0), "digest bytes cleared");
}

// Traverse every enabled path as a user would. No inferred word or
// unreachable completion, even for short entries such as "act".
const reached = new Set();
function visit(prefix) {
  const { choices, matches, letters } = seedPickerOptions(prefix);
  const words = prefix ? bip39Completions(prefix, 2048) : null;
  if (prefix.length > 4 || !matches || choices.length > 3 ||
      (words && matches !== words.length) || (!letters.size && !choices.length)) {
    throw Error("Invalid picker branch");
  }
  for (const word of choices) {
    if (!words?.includes(word)) throw Error("Invalid picker choice");
    reached.add(word);
  }
  for (const letter of letters) visit(prefix + letter);
}
visit("");
ok(reached.size === 2048, "all 2048 words selectable in at most four letters");
ok(seedPickerOptions("act").choices.includes("act") && seedPickerOptions("act").letters.has("i"),
  "a short exact match and its longer alternatives coexist");
ok(!seedPickerOptions("zzzz").choices.length && !seedPickerOptions("zzzz").letters.size,
  "an absent prefix offers no choices or keys");

if (failed) {
  console.error(`\n${failed} failed`);
  process.exit(1);
}
console.log("\nall passed");
