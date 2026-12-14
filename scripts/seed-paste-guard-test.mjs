#!/usr/bin/env node
/**
 * An unnumbered paste does not replace part of a seed grid that holds more
 * words than the paste has.
 *
 * Before this guard, twelve words pasted into the first box of a grid holding
 * twenty-four replaced words 1 to 12 and left 13 to 24 standing: the words in
 * 1 to 12 were gone with no undo, and the grid held two phrases. `decidePaste`
 * now refuses that, whole, and says why, and so for any paste that would
 * replace a different word while keeping a word in a box it does not reach. What it must keep doing is pinned
 * too: a paste over a grid that holds no more words than it does, the second
 * half of a phrase into empty boxes, a two-word fix, and a numbered list.
 *
 * This drives the pure decision (esbuild bundles the component; nothing is
 * rendered). The control bites: with the
 * `FULLER_GRID_RUN` block removed from `decidePaste`, every "refused" case
 * below is placed instead.
 */
import esbuild from "esbuild";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";

const HERE = dirname(fileURLToPath(import.meta.url));
const out = join(mkdtempSync(join(tmpdir(), "seed-paste-")), "seed-grid.mjs");
await esbuild.build({
  entryPoints: [join(HERE, "..", "src", "components", "seed-grid.tsx")],
  bundle: true,
  format: "esm",
  platform: "node",
  outfile: out,
  logLevel: "error",
  jsx: "automatic",
  tsconfig: join(HERE, "..", "tsconfig.json"),
});
const { decidePaste, fullerGridMessage } = await import(pathToFileURL(out).href);

let failed = 0;
const ok = (cond, msg, detail = "") => {
  if (!cond) {
    console.error("FAIL:", msg, detail);
    failed++;
  } else console.log("ok   ", msg);
};

// The first 24 words of the BIP-39 list, and the next 24. Not phrases; what is
// checked is where words go, not whether a checksum holds.
const A = ("abandon ability able about above absent absorb abstract absurd abuse access accident " +
  "account accuse achieve acid acoustic acquire across act action actor actress actual").split(" ");
const B = ("adapt add addict address adjust admit adult advance advice aerobic affair afford " +
  "afraid again age agent agree ahead aim air airport aisle alarm alert").split(" ");
const empty = (n) => Array.from({ length: n }, () => "");
const same = (x, y) => JSON.stringify(x) === JSON.stringify(y);

function refused(words, at, text, kept, pasted, msg) {
  const r = decidePaste(words, at, text);
  ok(r.kind === "refuse" && r.message === fullerGridMessage(kept, pasted), `refused: ${msg}`, JSON.stringify(r).slice(0, 200));
}
function placed(words, at, text, expected, msg) {
  const r = decidePaste(words, at, text);
  ok(r.kind === "place" && same(r.words, expected), `placed: ${msg}`, JSON.stringify(r).slice(0, 200));
}

// Refused: the paste would replace different words and keep others.
refused(A, 0, B.slice(0, 12).join(" "), 12, 12, "12 words into box 1 of a full 24-word grid");
refused(A, 12, B.slice(0, 12).join(" "), 12, 12, "12 words into box 13 of a full 24-word grid");
refused(A.slice(0, 12), 0, B.slice(0, 3).join(" "), 9, 3, "3 words into a full 12-word grid");
refused(A.slice(0, 12), 4, B.slice(0, 11).join(", "), 4, 11, "11 comma-separated words into box 5 of a full 12-word grid");
refused([...A.slice(0, 15), ...empty(3)], 0, B.slice(0, 12).join("\n"), 3, 12, "12 words over an 18-word grid holding 15");
refused([...A.slice(0, 20), ...empty(4)], 0, B.slice(0, 15).join(" "), 5, 15, "15 words over a 24-word grid holding 20");

// Capacity is measured from the starting box, even on an empty grid.
for (const at of [0, 1, 12, 22]) {
  const action = decidePaste(empty(24), at, B.slice(at).join(" "));
  ok(action.kind === "place" && action.words.slice(at).join(" ") === B.slice(at).join(" "),
    `all ${24 - at} words fit from box ${at + 1}`);
}
for (const [at, count] of [[0, 25], [1, 24], [12, 24], [23, 2]]) {
  for (const grid of [empty(24), A]) {
    const action = decidePaste(grid, at, [...B, ...B].slice(0, count).join(" "));
    ok(action.kind === "refuse" && action.overflow === true && !action.message.includes(B[0]),
       `reject ${count} words in box ${at+1} without echoing them`);
  }
}
refused(A.slice(0, 12), 1, B.slice(0, 12).join(" "), 1, 12, "12 words into box 2 of a full 12-word grid");
refused([...A.slice(0, 12), ...empty(12)], 4, B.slice(0, 12).join(" "), 4, 12, "12 words into box 5 of a 24-word grid holding 12");

// Placed: nothing is lost, or the grid holds no more than the paste.
placed(A.slice(0, 12), 0, B.slice(0, 12).join(" "), B.slice(0, 12), "12 words over a full 12-word grid replace it, as before");
placed(A, 0, B.join(" "), B, "24 words over a full 24-word grid replace it, as before");
placed([...A.slice(0, 12), ...empty(12)], 12, B.slice(0, 12).join(" "), [...A.slice(0, 12), ...B.slice(0, 12)], "the second half into empty boxes 13 to 24");
placed(A.slice(0, 12), 12, B.slice(0, 12).join(" "), [...A.slice(0, 12), ...B.slice(0, 12)], "the second half grows a full 12-word grid to 24");
placed(A, 0, A.slice(0, 12).join(" "), A, "12 words that match the boxes they land on");
placed(A.slice(0, 12), 2, "absent absorb", [...A.slice(0, 2), "absent", "absorb", ...A.slice(4, 12)], "a two-word fix in a full grid");
placed([...A.slice(0, 3), ...empty(9)], 0, B.slice(0, 12).join(" "), B.slice(0, 12), "12 words over a grid holding 3");
placed([...A.slice(0, 12), ...empty(12)], 0, B.slice(0, 12).join(" "), [...B.slice(0, 12), ...empty(12)], "12 words over a 24-word grid holding 12");
{
  const numbered = B.slice(0, 12).map((w, k) => `${k + 1}. ${w}`).join("\n");
  placed(A, 0, numbered, [...B.slice(0, 12), ...A.slice(12)], "a numbered list goes where its numbers say, unchanged");
}

// The message: counts only, the remedy fits the count, plain ASCII.
const m12 = fullerGridMessage(12, 12);
ok(m12.startsWith("Nothing was placed.") && m12.includes("This paste of 12 words") && m12.includes("keep 12 other words"), "the message gives both counts");
ok(fullerGridMessage(1, 12).includes("keep 1 other word from"), "one word kept is said in the singular");
ok(m12.includes("set the length above the grid to 12 and paste into box 1"), "a phrase-length paste is offered the length, and box 1");
ok(!fullerGridMessage(12, 5).includes("set the length"), "a paste of 5 is not offered a length of 5");
ok(!m12.includes("Clear the grid"), "the message does not bring back the old clear-the-grid refusal");
ok(/^[\x20-\x7e]*$/.test(m12) && !/—/.test(m12), "the message is plain ASCII");
{
  // Counts only, never a word: two different pastes of the same size, over two
  // different grids of the same size, get the same message.
  const one = decidePaste(A, 0, B.slice(0, 12).join(" "));
  const two = decidePaste(B, 0, A.slice(12).join(" "));
  ok(one.kind === "refuse" && two.kind === "refuse" && one.message === two.message, "the message names no word");
}

if (failed) {
  console.error(`\n${failed} failed`);
  process.exit(1);
}
console.log("\nall passed");
