#!/usr/bin/env node
/**
 * §7.3 KMPART2, tested on the TypeScript side directly.
 *
 * The conformance suite already proves the TypeScript and the Python reference
 * emit byte-identical v2 envelopes and reassemble each other's. What that gate
 * does not exercise is the *diagnosis* KMPART2 exists for: a corrupt part named
 * by index, a truncated tail caught by length or fingerprint, a mixed set
 * refused. Those are the whole reason the version exists, so they get a test
 * whose controls bite, and it fails whether the decoder accepts damage it should
 * refuse or refuses a set it should accept. Node cannot run the TS directly, so
 * it is esbuild-bundled first, the same way the rest of the project reaches its
 * `.ts`. The paper module needs only `crypto.subtle` and base64, no heavy deps.
 */
import esbuild from "esbuild";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";

const HERE = dirname(fileURLToPath(import.meta.url));
const src = join(HERE, "..", "src", "lib", "keym-v2-paper.ts");
const out = join(mkdtempSync(join(tmpdir(), "envv2-")), "keym-v2-paper.mjs");
await esbuild.build({ entryPoints: [src], bundle: true, format: "esm", platform: "node", outfile: out });
const m = await import(pathToFileURL(out).href);

let failed = 0;
const ok = (cond, msg) => {
  if (!cond) { console.error("FAIL:", msg); failed++; }
  else console.log("ok   ", msg);
};
const rejects = async (fn, needle, msg) => {
  try { await fn(); ok(false, msg + " (did not throw)"); }
  catch (e) { ok(String(e.message).includes(needle), `${msg} (${String(e.message).slice(0, 50)})`); }
};

// A real-ish container: any bytes, split small so there are several parts.
const container = Uint8Array.from({ length: 500 }, (_, i) => (i * 7 + 3) & 0xff);
const parts = await m.encodePaperPartsV2(container, 120);
ok(parts.length > 1, "a container spans several v2 parts");
ok(parts.every((p) => p.startsWith("KMPART2:")), "every part is a KMPART2");

// Round-trip, and out of order, and via the version dispatcher.
const back = await m.decodePaperPartsV2(parts);
ok(back.length === container.length && back.every((b, i) => b === container[i]), "v2 parts round-trip");
ok((await m.decodePaperPartsV2([...parts].reverse())).length === container.length, "v2 parts reassemble out of order");
ok((await m.decodePaperPartsAny(parts)).length === container.length, "decodePaperPartsAny reads a v2 set");

// A corrupt part is named by index, not blamed on the whole set.
const corrupt = [...parts];
const f = corrupt[1].split(":");
f[4] = (f[4][0] === "A" ? "B" : "A") + f[4].slice(1);
corrupt[1] = f.join(":");
await rejects(() => m.decodePaperPartsV2(corrupt), "Part 2", "a corrupt part is named by its index");

// A truncated tail whose per-part checksum was recomputed still cannot pass:
// the length and the whole-container fingerprint are the guarantees.
const enc = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const dec = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0));
async function sha(...parts) {
  let n = 0; for (const p of parts) n += p.length;
  const buf = new Uint8Array(n); let at = 0; for (const p of parts) { buf.set(p, at); at += p.length; }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
}
const CTX = new TextEncoder().encode("keymaker.v2.part-checksum");
const tail = parts[parts.length - 1].split(":");
const shortSlice = dec(tail[4]).slice(0, -1);
tail[4] = enc(shortSlice);
tail[5] = enc((await sha(CTX, shortSlice)).slice(0, 4));
const forged = [...parts.slice(0, -1), tail.join(":")];
await rejects(() => m.decodePaperPartsV2(forged), "", "a truncated tail is caught by length or fingerprint");

// Two backups do not silently merge: the fingerprints differ.
const other = await m.encodePaperPartsV2(Uint8Array.from({ length: 300 }, () => 9), 120);
await rejects(() => m.decodePaperPartsV2([parts[0], other[1]]), "different backups", "parts from different backups are refused");

// A wrong-shaped line is refused, not silently skipped.
await rejects(() => m.decodePaperPartsV2(["KMPART2:not-a-real-part"]), "Not a v2 paper part", "a wrong-shaped line is refused");

// A body that cannot be base64 is named as that, in words a person can act
// on: atob's own DOMException ("Invalid character") was what the notice used
// to show. One character dropped from a part makes its length 1 mod 4.
{
  const f = parts[1].split(":");
  while (f[4].length % 4 !== 1) f[4] += "A";
  const short = [...parts];
  short[1] = f.join(":");
  await rejects(() => m.decodePaperPartsV2(short), "one character short", "a part one character off is named as that, not as an invalid character");
  // A character outside the alphabet never reaches the decoder: the part
  // shape is checked first, and that refusal already names the line.
  const g = parts[1].split(":");
  g[4] = "!" + g[4].slice(1);
  const junk = [...parts];
  junk[1] = g.join(":");
  await rejects(() => m.decodePaperPartsV2(junk), "Not a v2 paper part", "a part with a character outside the alphabet is refused by shape");
}

// A self-extracting page whose marked region was mangled is reported as a
// page problem. dearmor's refusal is §6's "Decryption failed.", which is
// right for a container and wrong for a file: it sends the person to retype
// a password that was never wrong.
{
  const seSrc = join(HERE, "..", "src", "lib", "keym-v2-selfextract.ts");
  const seOut = join(mkdtempSync(join(tmpdir(), "envse-")), "keym-v2-selfextract.mjs");
  await esbuild.build({ entryPoints: [seSrc], bundle: true, format: "esm", platform: "node", outfile: seOut });
  const se = await import(pathToFileURL(seOut).href);
  await rejects(
    () => se.extractSelfExtract(`${se.KEYM2_SELFEXTRACT_BEGIN}keym2:!!!!${se.KEYM2_SELFEXTRACT_END}`),
    "not intact base64",
    "a mangled self-extracting page is reported as a page problem, not as a wrong password"
  );
}

// looksLikePaperPart / describePaperPart read v2, as the wrong-box report needs.
ok(m.looksLikePaperPart(parts[0]), "looksLikePaperPart recognises a v2 part");
const d = m.describePaperPart(parts[2]);
ok(d && d.index === 3 && d.total === parts.length, "describePaperPart reads a v2 part's i of n");

// R02: the QR-capacity trap. `paperCapacityV2` reserves the KMPART2 metadata —
// the 22-char fingerprint, the length, the checksum, the separators — so every
// part it sizes fits one symbol. Reusing `paperCapacity`'s KMPART1 figure would
// push a part past the budget; the control shows it does, which is the defect a
// naive swap of the v1 writer would have shipped.
const budget = m.PAPER_QR_MAX_BYTES;
const capacity = m.paperCapacityV2(budget);
for (const size of [1, capacity, capacity + 1, capacity * 300, capacity * 300 + 1]) {
  const layout = m.paperLayout(size);
  const actual = await m.encodePaperPartsForPrint(new Uint8Array(size));
  ok(layout.symbols === actual.length && layout.tooLarge === (actual.length > 300),
    "print preview agrees with the encoder at " + size + " sealed bytes");
}
const big = Uint8Array.from({ length: 6000 }, (_, i) => (i * 13 + 1) & 0xff);
const fit = await m.encodePaperPartsV2(big, m.paperCapacityV2(budget));
ok(fit.every((p) => p.length <= budget), `every v2 part fits the ${budget}-char symbol budget`);
const over = await m.encodePaperPartsV2(big, m.paperCapacity(budget));
ok(over.some((p) => p.length > budget), "control: the v1 (KMPART1) capacity overflows a v2 symbol");

// §7.3 "Symbol size": the paper vault's own parts fill a version-25 level-M
// symbol and no more. This is the size the sheet prints, through the one
// function the app calls.
ok(m.PAPER_QR_VERSION === 25 && m.PAPER_QR_MAX_BYTES === 997, "the paper budget is version 25 at level M, 997 bytes");
ok(m.paperCapacityV2(m.PAPER_QR_MAX_BYTES) === 702, "a printed KMPART2 part carries 702 container bytes");
const printed = await m.encodePaperPartsForPrint(big);
ok(printed.every((p) => p.length <= 997) && printed.length === Math.ceil(big.length / 702),
  "the printed parts are sized to the version-25 budget and never over it");

console.log(failed === 0 ? "\nAll recovery-envelope checks passed." : `\n${failed} check(s) FAILED.`);
process.exit(failed === 0 ? 0 : 1);
