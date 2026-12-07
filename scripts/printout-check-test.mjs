#!/usr/bin/env node
/**
 * "Check this printout" (src/lib/printout-check.ts): each printed code reads
 * back, and is from this backup or is said not to be.
 *
 * Two real containers, A and B, each with its own share set, written by the
 * shipping encryptor. Every code A's paper would carry is checked against A
 * (belongs), against B (does not), against A's header alone (strips yes, parts
 * unknown, since a part needs the whole container), and against nothing
 * (unknown). Then the codes that must not pass: a damaged strip, a damaged
 * part, and a strip whose set id matches A's only in its first four bytes,
 * which only a full sixteen-byte comparison refuses (§6).
 *
 * S-04: a backup written with "The strips need the password too" (§4.8, slot 0x03)
 * is a backup with strips like any other, and says its strips need the password.
 *
 * Controls, each shown to fail this suite: comparing four bytes of a KMSHARE2
 * set id; skipping the part checksum; treating a header as a whole container.
 */
import esbuild from "esbuild";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";

const HERE = dirname(fileURLToPath(import.meta.url));
const LIB = join(HERE, "..", "src", "lib");
const dir = mkdtempSync(join(tmpdir(), "km-printout-"));
const entry = join(dir, "entry.ts");
writeFileSync(
  entry,
  [
    `export * from ${JSON.stringify(join(LIB, "printout-check.ts"))};`,
    `export { encryptKeym2, encryptKeym2WithSharesRequired, addShamirSlotKeym2, armorKeym2, shamirSlotSaltsKeym2, shareSlotsKeym2, KEYM2_HEADER_PEEK_BYTES } from ${JSON.stringify(join(LIB, "keym-v2.ts"))};`,
    `export { encodePaperParts, encodePaperPartsV2 } from ${JSON.stringify(join(LIB, "keym-v2-paper.ts"))};`,
    `export { decodeShareV2, encodeShareV2 } from ${JSON.stringify(join(LIB, "keym-v2-shamir.ts"))};`,
    `export { containerSetCodes } from ${JSON.stringify(join(LIB, "..", "components", "encryptor", "shared.ts"))};`,
    `export { shareSetCode } from ${JSON.stringify(join(LIB, "keym-v2-shamir.ts"))};`,
    `export { KdfId, CipherId } from ${JSON.stringify(join(LIB, "keymaker-crypto.ts"))};`,
  ].join("\n")
);
const out = join(dir, "bundle.mjs");
await esbuild.build({
  entryPoints: [entry], bundle: true, format: "esm", platform: "node", outfile: out, logLevel: "error",
  tsconfig: join(HERE, "..", "tsconfig.json"),
});
const m = await import(out);

let failed = 0;
const ok = (cond, msg, detail = "") => {
  if (!cond) {
    console.error("FAIL:", msg, detail);
    failed++;
  } else console.log("ok   ", msg);
};

const PASSWORD = "printout check password 7731";
const opts = { kdf: { kdf: m.KdfId.PBKDF2, params: { iterations: 600_000 } }, cipher: m.CipherId.AES_256_GCM };
async function backupWithShares(tag) {
  const base = await m.encryptKeym2(new TextEncoder().encode(`backup ${tag} `.repeat(200)), PASSWORD, null, opts);
  return m.addShamirSlotKeym2(base, { password: PASSWORD }, 2, 3);
}
const A = await backupWithShares("A");
const B = await backupWithShares("B");
// S-04. "The strips need the password too" (§4.8): one 0x03 slot, whose strips are
// ordinary KMSHARE2 records with a set id and a set code like any other.
async function backupWithSharesRequired(tag) {
  return m.encryptKeym2WithSharesRequired(
    new TextEncoder().encode(`backup ${tag} `.repeat(200)), PASSWORD, null, opts, 2, 3);
}
const C = await backupWithSharesRequired("C");
const D = await backupWithSharesRequired("D");
const plain = await m.encryptKeym2(new TextEncoder().encode("no shares here"), PASSWORD, null, opts);

// Small parts so a backup spans several symbols, as a printed one does.
const partsA = await m.encodePaperPartsV2(A.container, 400);
const partsB = await m.encodePaperPartsV2(B.container, 400);
ok(partsA.length > 1, `A prints as several parts (${partsA.length})`);

const full = (c) => ({ container: c, header: c.subarray(0, m.KEYM2_HEADER_PEEK_BYTES) });
const headerOnly = (c) => ({ container: null, header: c.subarray(0, m.KEYM2_HEADER_PEEK_BYTES) });
const nothing = { container: null, header: null };
const check = (text, backup) => m.checkPrintoutCode(text, backup);

// --- strips ---------------------------------------------------------------
for (const [i, strip] of A.shares.entries()) {
  const f = await check(strip, full(A.container));
  ok(f.kind === "strip" && f.belongs === "yes" && f.index === i + 1 && f.threshold === 2,
    `A's strip ${i + 1} belongs to A`, JSON.stringify(f));
}
ok((await check(A.shares[0], full(B.container))).belongs === "no", "A's strip does not belong to B");
ok((await check(A.shares[0], headerOnly(A.container))).belongs === "yes",
  "a strip is matched against the header alone, as for a file written straight to disk");
ok((await check(A.shares[0], nothing)).belongs === "unknown", "with no backup, a strip reads but is not matched");
ok((await check(A.shares[0], full(plain))).belongs === "no", "a backup with no share slot owns no strip");
ok((await check(A.shares[0].toLowerCase().replace(/-/g, " "), full(A.container))).belongs === "yes",
  "a strip copied by hand, lower case with spaces, still matches");
{
  const f = await check(A.shares[0], full(A.container));
  ok(f.setCode !== null && A.shares[0].startsWith(`KMSHARE2:${f.setCode}-`), "the finding carries the strip's set code");
}

// A set id that agrees with A's in its first four bytes only. The strip's own
// checksum is valid, so only the full comparison can refuse it.
{
  const s = await m.decodeShareV2(A.shares[0]);
  const near = s.setId.slice();
  for (let i = 4; i < near.length; i++) near[i] ^= 0xff;
  const nearText = await m.encodeShareV2({ ...s, setId: near });
  ok((await check(nearText, full(A.container))).belongs === "no",
    "a strip whose set id matches only its first four bytes is not A's");
}

// A strip with one character changed fails its checksum.
{
  const body = A.shares[1];
  const at = body.length - 3;
  const damaged = body.slice(0, at) + (body[at] === "0" ? "1" : "0") + body.slice(at + 1);
  ok((await check(damaged, full(A.container))).kind === "strip-damaged", "a damaged strip is named as damaged");
}

// --- S-04: strips that need the password too (0x03) -------------------------------
for (const [i, strip] of C.shares.entries()) {
  const f = await check(strip, full(C.container));
  ok(f.kind === "strip" && f.belongs === "yes" && f.index === i + 1 && f.threshold === 2,
    `password-and-shares strip ${i + 1} belongs to its own backup`, JSON.stringify(f));
  ok(f.needsPassword === true, `password-and-shares strip ${i + 1} is said to need the password`, JSON.stringify(f));
  ok(!m.printoutFindingIsProblem(f), `password-and-shares strip ${i + 1} is not a problem`);
}
ok((await check(C.shares[0], headerOnly(C.container))).belongs === "yes",
  "a password-and-shares strip is matched against the header alone");
ok((await check(C.shares[0], full(D.container))).belongs === "no",
  "a strip of one password-and-shares backup does not belong to another");
ok((await check(D.shares[1], full(C.container))).belongs === "no", "and the other way round");
ok((await check(C.shares[0], full(A.container))).belongs === "no",
  "a password-and-shares strip does not belong to a shares-only backup");
ok((await check(A.shares[0], full(C.container))).belongs === "no",
  "a shares-only strip does not belong to a password-and-shares backup");
ok((await check(C.shares[0], full(plain))).belongs === "no", "a password-only backup owns no strip");
ok((await check(C.shares[0], nothing)).belongs === "unknown",
  "with no backup, a password-and-shares strip reads but is not matched");
{
  const s = await m.decodeShareV2(C.shares[0]);
  const near = s.setId.slice();
  for (let i = 4; i < near.length; i++) near[i] ^= 0xff;
  const nearText = await m.encodeShareV2({ ...s, setId: near });
  ok((await check(nearText, full(C.container))).belongs === "no",
    "a strip matching a password-and-shares set only in its first four bytes is not its");
}
{
  const said = m.describePrintoutFinding(await check(C.shares[0], full(C.container)));
  ok(/with the password/.test(said) && /belongs to this backup/.test(said) && !/any 2 open it:/.test(said),
    "a matching password-and-shares strip is said to need the password as well", said);
  const wrong = m.describePrintoutFinding(await check(C.shares[0], full(D.container)));
  ok(/different backup/.test(wrong),
    "a foreign password-and-shares strip is still said to be from a different backup", wrong);
}
{
  // Shares-only is unchanged: no claim about a password, same sentence as before.
  const f = await check(A.shares[0], full(A.container));
  ok(f.needsPassword === false, "a shares-only strip does not claim to need the password", JSON.stringify(f));
  ok(/any 2 open it: reads correctly and belongs to this backup/.test(m.describePrintoutFinding(f)),
    "a shares-only strip is described as before", m.describePrintoutFinding(f));
}

// --- R1: what is said when the strip matched no slot -------------------------
// The slot type is then not known, so nothing may be said about the password
// either way: neither "strips alone open it" nor "the password is needed".
const NEUTRAL = /any 2 open it, with the password if the backup was made that way: /;
for (const [what, strip, backup, belongs] of [
  ["a password-and-shares strip, no backup on screen", C.shares[0], nothing, "unknown"],
  ["a password-and-shares strip, a different password-and-shares backup", C.shares[0], full(D.container), "no"],
  ["a password-and-shares strip, a shares-only backup", C.shares[0], full(A.container), "no"],
  ["a shares-only strip, no backup on screen", A.shares[0], nothing, "unknown"],
  ["a shares-only strip, a different shares-only backup", A.shares[0], full(B.container), "no"],
  ["a shares-only strip, a password-and-shares backup", A.shares[0], full(C.container), "no"],
]) {
  const f = await check(strip, backup);
  const said = m.describePrintoutFinding(f);
  ok(f.belongs === belongs && f.needsPassword === null, `${what}: no claim about the password`, JSON.stringify(f));
  ok(NEUTRAL.test(said) && !/any 2 open it:/.test(said) && !/with the password open it:/.test(said),
    `${what}: said neutrally`, said);
}
ok(/different backup/.test(m.describePrintoutFinding(await check(C.shares[0], full(D.container)))),
  "a foreign strip is still said to be from a different backup");
ok(/no backup on screen/.test(m.describePrintoutFinding(await check(C.shares[0], nothing))),
  "a strip with no backup is still said to have nothing to compare with");

// --- R2: the comparison is the whole set id, byte for byte ---------------------
for (const [what, source, own, other] of [
  ["a shares-only strip", A, full(A.container), full(B.container)],
  ["a password-and-shares strip", C, full(C.container), full(D.container)],
]) {
  const s = await m.decodeShareV2(source.shares[0]);
  for (const byte of [0, 1, 3, 4, 8, 14, 15]) {
    const near = s.setId.slice();
    near[byte] ^= 0x01;
    const text = await m.encodeShareV2({ ...s, setId: near });
    ok((await check(text, own)).belongs === "no", `${what} differing only in set id byte ${byte} is not the backup's`);
  }
  const same = await m.encodeShareV2({ ...s, setId: s.setId.slice() });
  ok((await check(same, own)).belongs === "yes", `${what} re-encoded unchanged still is`);
  ok((await check(same, other)).belongs === "no", `${what} is not the other backup's`);
}

// --- R2: a backup with several share slots ---------------------------------------
{
  // [0x03, 0x02]: the passphrase-and-shares set from C, then a plain share set.
  const E = await m.addShamirSlotKeym2(C.container, { password: PASSWORD, shares: C.shares.slice(0, 2) }, 3, 5);
  const slots = m.shareSlotsKeym2(E.container);
  ok(slots.length === 2 && slots[0].needsPassword === true && slots[1].needsPassword === false,
    "the two-set backup has a password-and-shares slot then a plain one", JSON.stringify(slots.map((x) => x.needsPassword)));
  for (const backup of [full(E.container), headerOnly(E.container)]) {
    for (const [i, strip] of C.shares.entries()) {
      const f = await check(strip, backup);
      ok(f.belongs === "yes" && f.needsPassword === true && f.threshold === 2,
        `the first set's strip ${i + 1} matches its own slot, which needs the password`, JSON.stringify(f));
    }
    for (const [i, strip] of E.shares.entries()) {
      const f = await check(strip, backup);
      ok(f.belongs === "yes" && f.needsPassword === false && f.threshold === 3,
        `the second set's strip ${i + 1} matches its own slot, which does not`, JSON.stringify(f));
    }
    for (const foreign of [D.shares[0], A.shares[0], B.shares[0]]) {
      const f = await check(foreign, backup);
      ok(f.belongs === "no" && f.needsPassword === null, "a strip of another backup matches neither slot", JSON.stringify(f));
    }
  }
  ok(m.shamirSlotSaltsKeym2(E.container).length === 2, "both share slots give a salt for the sheet's set codes");
  const codes = await m.containerSetCodes(E.container);
  ok(codes.length === 2 && C.shares[0].startsWith(`KMSHARE2:${codes[0]}-`) && E.shares[0].startsWith(`KMSHARE2:${codes[1]}-`),
    "the sheet prints a set code for each, in slot order", JSON.stringify(codes));
}

{
  // The slot salts the printed set codes come from: every share slot, either type.
  ok(m.shamirSlotSaltsKeym2(C.container).length === 1, "a password-and-shares backup has one share slot");
  ok(m.shamirSlotSaltsKeym2(A.container).length === 1, "a shares-only backup has one share slot");
  ok(m.shamirSlotSaltsKeym2(plain).length === 0, "a password-only backup has none");
}
{
  // The paper vault's sheet prints these set codes beside the container (shared.ts).
  const codes = await m.containerSetCodes(C.container);
  const salts = m.shamirSlotSaltsKeym2(C.container);
  ok(codes.length === 1 && codes[0] === (await m.shareSetCode(salts[0])) && C.shares[0].startsWith(`KMSHARE2:${codes[0]}-`),
    "the sheet's set code for a password-and-shares backup is the code its strips begin with", JSON.stringify(codes));
  ok((await m.containerSetCodes(A.container)).length === 1, "a shares-only backup still has its set code on the sheet");
  ok((await m.containerSetCodes(plain)).length === 0, "a password-only backup prints no set code");
}

// --- container symbols ------------------------------------------------------
for (const part of partsA) {
  const f = await check(part, full(A.container));
  ok(f.kind === "part" && f.belongs === "yes", `A's ${f.index}/${f.total} belongs to A`, JSON.stringify(f));
}
ok((await check(partsB[0], full(A.container))).belongs === "no", "B's symbol does not belong to A");
ok((await check(partsA[0], headerOnly(A.container))).belongs === "unknown",
  "a symbol is not matched against a header: its fingerprint covers the whole container");
{
  // A slice character changed, the checksum left alone: still well-formed.
  const fields = partsA[1].split(":");
  const slice = fields[4];
  fields[4] = (slice[0] === "A" ? "B" : "A") + slice.slice(1);
  const f = await check(fields.join(":"), full(A.container));
  ok(f.kind === "part-damaged" && f.index === 2, "a symbol that did not read back intact is named", JSON.stringify(f));
}
{
  const v1 = m.encodePaperParts(A.container, 400);
  const f = await check(v1[0], full(A.container));
  ok(f.kind === "part-v1", "a KMPART1 part reads, and is said to carry no fingerprint", JSON.stringify(f));
}

// --- the whole backup in one code, and anything else --------------------------
ok((await check(m.armorKeym2(A.container), full(A.container))).belongs === "yes", "A's armor is A");
ok((await check(m.armorKeym2(B.container), full(A.container))).belongs === "no", "B's armor is not A");
ok((await check("https://example.com/", full(A.container))).kind === "other", "a stranger's QR is not a Keymaker code");

// --- what is said -------------------------------------------------------------
{
  const yes = m.describePrintoutFinding(await check(A.shares[0], full(A.container)));
  const no = m.describePrintoutFinding(await check(partsB[0], full(A.container)));
  ok(/belongs to this backup/.test(yes) && !m.printoutFindingIsProblem(await check(A.shares[0], full(A.container))),
    "a match is said plainly, and is not a problem", yes);
  ok(/different backup/.test(no) && m.printoutFindingIsProblem(await check(partsB[0], full(A.container))),
    "a mismatch is said plainly, and is a problem", no);
}

console.log(failed ? `\n${failed} failed` : "\nAll printout checks passed.");
process.exit(failed ? 1 : 0);
