#!/usr/bin/env python3
"""
Parity gate for the release statement of docs/PQ-RELEASE-SIGNATURE.md 11.1.

Two implementations of that section exist:

    reference/pq_statement.py     (Python: library and CLI `build` / `check`)
    scripts/pq-statement.mjs      (JavaScript: library and CLI `build`)

Each was written from the prose alone. This gate runs both against the same
inputs and fails on any disagreement. It compares the EMITTED BYTES, not a
round trip: two implementations can decode each other's output and still
disagree about how to write it (CLAUDE.md, "The parity gate must compare the
emitted bytes").

What is compared
    1. Writer bytes. Valid inputs through both library builders and both CLIs
       (real temporary files) must give byte-identical output, which must also
       equal the form written out by hand in this file.
    2. Writer refusal. Invalid inputs must be refused by both builders, and by
       both CLIs with the same non-zero exit status and nothing on stdout.
    3. Reader agreement. Valid statements, every malformed form 11.1 names,
       line-structure edits, and single-byte mutations (replace, insert and
       delete at every position, with hostile bytes) must give the same
       accept or reject from both readers, and the same five field values when
       both accept. The WORDING of a rejection is not compared (11.1: "which
       rule is reported" is unspecified).
    4. Each writer accepts exactly the inputs its own reader accepts.

Every call that a real divergence could make raise is guarded, so a
disagreement prints one line naming the input instead of a traceback. A call
that raises anything other than StatementError is reported as a crash.

Environment
    PQ_STATEMENT_PY   path of the Python implementation (default: the repository file)
    PQ_STATEMENT_JS   path of the JavaScript implementation (default: the repository file)

These exist so that negative controls run against patched COPIES and never
touch the working tree. Only the standard library and `node` are needed.

Run with:  python3 reference/pq_statement_crosstest.py
Prints one "ok" or "FAIL" line per check group and a final count; exits
non-zero if any group failed.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import importlib.util
import itertools
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

PY_PATH = Path(os.environ.get("PQ_STATEMENT_PY") or ROOT / "reference" / "pq_statement.py").resolve()
JS_PATH = Path(os.environ.get("PQ_STATEMENT_JS") or ROOT / "scripts" / "pq-statement.mjs").resolve()

LABEL = "keymaker release statement v1"
# Field name as written, key used by the Python library, key used by the JS library.
FIELDS = (
    ("repository", "repository", "repository"),
    ("tag", "tag", "tag"),
    ("commit", "commit", "commit"),
    ("sha256sums-sha256", "sha256sums_sha256", "sha256sumsSha256"),
    ("tarball-sha256", "tarball_sha256", "tarballSha256"),
)
HEX_LEN = {"commit": 40, "sha256sums-sha256": 64, "tarball-sha256": 64}

results: list = []


def report(name: str, ok: bool, detail: list | None = None) -> None:
    results.append((name, ok))
    if ok:
        print(f"ok    {name}")
        return
    first, *more = detail or ["(no detail)"]
    print(f"FAIL  {name}: {first}")
    for line in more[:2]:
        print(f"      {line}")


def die(name: str, why: str) -> None:
    """A precondition failed; nothing further can be compared."""
    report(name, False, [why])
    print(f"\n{len(results)} checks, {sum(1 for _, ok in results if not ok)} failed")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Loading the two implementations
# ---------------------------------------------------------------------------

def load_python():
    try:
        spec = importlib.util.spec_from_file_location("pq_statement_under_test", str(PY_PATH))
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load {PY_PATH}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for need in ("build_statement", "parse_statement", "StatementError", "tarball_name"):
            if not hasattr(mod, need):
                raise ImportError(f"missing {need}")
        return mod
    except BaseException as e:  # noqa: BLE001 - a patched copy may fail in any way
        die("python implementation loads", f"{PY_PATH}: {type(e).__name__}: {e}")


NODE = shutil.which("node")
if NODE is None:
    die("node is available", "no `node` on PATH")

PY = load_python()
report("python implementation loads", True)


# ---------------------------------------------------------------------------
# Outcomes. One shape for both sides, so a disagreement is a plain inequality.
#   ("A", fields)   accepted; fields is the five values as a tuple
#   ("B", bytes)    a builder emitted these bytes
#   ("R", reason)   refused with StatementError
#   ("X", reason)   anything else: a crash, which is never acceptable
#   ("F", reason)   a CLI that exited without emitting a statement
# The reason string is shown, never compared.
# ---------------------------------------------------------------------------

def kind(o):
    return o[0]


def same(a, b) -> bool:
    if kind(a) == "X" or kind(b) == "X":
        return False
    if kind(a) != kind(b):
        return False
    if kind(a) == "R":
        return True
    return a[1] == b[1]


def show(o) -> str:
    k = kind(o)
    if k == "A":
        return "accept " + repr(list(o[1]))
    if k == "B":
        return "emit " + repr(o[1])
    if k == "R":
        return "refuse"
    if k == "F":
        return "no output (" + str(o[1]) + ")"
    return "CRASH " + str(o[1])


def py_guard(fn):
    try:
        return fn()
    except PY.StatementError as e:
        return ("R", str(e))
    except BaseException as e:  # noqa: BLE001
        return ("X", f"{type(e).__name__}: {str(e)[:100]}")


def py_build(values: tuple):
    def go():
        out = PY.build_statement(*values)
        if not isinstance(out, bytes):
            return ("X", f"build returned {type(out).__name__}")
        return ("B", out)
    return py_guard(go)


def py_parse(data: bytes):
    def go():
        r = PY.parse_statement(data)
        return ("A", tuple(r[key] for _, key, _ in FIELDS))
    return py_guard(go)


def py_tarball(tag):
    def go():
        return ("B", PY.tarball_name(tag).encode("utf-8", "surrogatepass"))
    return py_guard(go)


# The JavaScript side is driven by one small ES module run once, with every
# case passed as JSON on stdin. The module under test is imported by absolute
# file URL; each call is guarded individually.
NODE_DRIVER = r"""
import fs from 'node:fs';
const req = JSON.parse(fs.readFileSync(0, 'utf8'));
let mod;
try {
  mod = await import(req.module);
} catch (e) {
  process.stdout.write(JSON.stringify({ loadError: String((e && e.stack) || e).slice(0, 600) }));
  process.exit(0);
}
const isSE = (e) => typeof mod.StatementError === 'function' && e instanceof mod.StatementError;
const why = (e) => `${e && e.name}: ${String(e && e.message).slice(0, 100)}`;
const run = (fn) => {
  try { return fn(); } catch (e) { return (isSE(e) ? 'R' : 'X') + why(e); }
};
const out = { build: [], parse: [], tarball: [] };
for (const f of req.build) {
  out.build.push(run(() => {
    const b = mod.buildStatement(f);
    if (!(b instanceof Uint8Array)) return 'X' + 'buildStatement returned ' + typeof b;
    return 'B' + Buffer.from(b).toString('hex');
  }));
}
for (const h of req.parse) {
  out.parse.push(run(() => {
    const r = mod.parseStatement(Buffer.from(h, 'hex'));
    return 'A' + JSON.stringify([r.repository, r.tag, r.commit, r.sha256sumsSha256, r.tarballSha256]);
  }));
}
for (const t of req.tarball) {
  out.tarball.push(run(() => 'B' + Buffer.from(String(mod.tarballName(t)), 'utf8').toString('hex')));
}
process.stdout.write(JSON.stringify(out));
"""


def js_decode(s: str, flavour: str):
    k, rest = s[0], s[1:]
    if k == "R":
        return ("R", rest)
    if k == "X":
        return ("X", rest)
    if k == "A":
        return ("A", tuple(json.loads(rest)))
    if k == "B":
        return ("B", bytes.fromhex(rest))
    return ("X", f"unreadable driver output {s[:40]!r}")


def run_js(build_values: list, parse_inputs: list, tarball_tags: list):
    payload = {
        "module": JS_PATH.as_uri(),
        "build": build_values,
        "parse": [d.hex() for d in parse_inputs],
        "tarball": tarball_tags,
    }
    try:
        cp = subprocess.run(
            [NODE, "--input-type=module", "-e", NODE_DRIVER],
            input=json.dumps(payload).encode("ascii"),
            capture_output=True,
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        die("javascript implementation loads", "node driver timed out")
    if cp.returncode != 0:
        die("javascript implementation loads",
            f"node driver exited {cp.returncode}: {cp.stderr.decode('utf-8', 'replace')[:300]}")
    try:
        out = json.loads(cp.stdout.decode("utf-8"))
    except ValueError as e:
        die("javascript implementation loads", f"driver output is not JSON: {e}")
    if "loadError" in out:
        die("javascript implementation loads", f"{JS_PATH}: {out['loadError']}")
    return (
        [js_decode(s, "build") for s in out["build"]],
        [js_decode(s, "parse") for s in out["parse"]],
        [js_decode(s, "tarball") for s in out["tarball"]],
    )


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------

REPO = "404SecNotFound/Keymaker-v2"
TAG = "v1.2.3"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
SUMS = "0123456789abcdef" * 4
TARB = "fedcba9876543210" * 4
BASE = (REPO, TAG, COMMIT, SUMS, TARB)


def template(values) -> bytes:
    """The form 11.1 shows, written out by hand. A third opinion on the bytes."""
    lines = [LABEL] + [f"{name}: {value}" for (name, _, _), value in zip(FIELDS, values)]
    return ("\n".join(lines) + "\n").encode("utf-8", "surrogatepass")


def js_values(values) -> dict:
    return {jskey: v for (_, _, jskey), v in zip(FIELDS, values)}


def with_field(index: int, value) -> tuple:
    v = list(BASE)
    v[index] = value
    return tuple(v)


rng = random.Random(20260101)
REPO_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"


def rand_hex(n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def rand_repo() -> str:
    def part():
        return "".join(rng.choice(REPO_CHARS) for _ in range(rng.choice((1, 2, 7, 39, 100))))
    return f"{part()}/{part()}"


def rand_tag() -> str:
    def num():
        return str(rng.choice((0, 1, 9, 10, 99, 100, 12345, rng.randrange(10**rng.randrange(1, 30)))))
    return f"v{num()}.{num()}.{num()}"


# --- valid builder inputs ---------------------------------------------------
valid_cases: list = [("baseline", BASE)]
for t in ("v0.0.0", "v0.0.1", "v0.1.0", "v1.0.0", "v10.20.30", "v0.10.0", "v100.0.0",
          "v9999999999.9999999999.9999999999", "v1" + "0" * 40 + ".0.0",
          "v" + "9" * 300 + ".0.1", "v" + "1" * 200 + "." + "2" * 200 + "." + "3" * 200,
          "v18446744073709551616.0.0", "v9007199254740993.9007199254740993.9007199254740993"):
    valid_cases.append((f"tag {t[:30]}", with_field(1, t)))
for r in ("a/b", ".github/x", "x/.github", "./.", "../..", "-/-", "_/_", "A/B", "0/0",
          "a.b-c_d/E.f-g_h", "-owner/-name", "o" * 100 + "/" + "n" * 100,
          "." * 100 + "/" + "-" * 100, REPO_CHARS + "/" + REPO_CHARS[::-1]):
    valid_cases.append((f"repository {r[:30]}", with_field(0, r)))
for i, name in ((2, "commit"), (3, "sums"), (4, "tarball")):
    n = 40 if i == 2 else 64
    for h in ("0" * n, "f" * n, "9" * n, "a" * n, ("0123456789abcdef" * 4)[:n], ("fedcba9876543210" * 4)[:n],
              ("abcdef" * 11)[:n], ("1234567890" * 7)[:n]):
        valid_cases.append((f"{name} {h[:12]}", with_field(i, h)))
for k in range(200):
    valid_cases.append((f"random {k}", (rand_repo(), rand_tag(), rand_hex(40), rand_hex(64), rand_hex(64))))

# --- invalid builder inputs (strings) --------------------------------------
BAD_REPO = [
    "", "a", "/", "a/", "/b", "a/b/c", "a//b", "a/b/", "/a/b", "a b/c", "a/b c", "a/b ", " a/b",
    "a/b\n", "\na/b", "a\n/b", "a/b\r", "a/b\t", "\ta/b", "a/b\r\n", "é/b", "a/ü", "a/b ",
    "a" * 101 + "/b", "a/" + "b" * 101, "a" * 101 + "/" + "b" * 101,
    "a\\b", "a:b/c", "a@b/c", "a/b?", "a/b#", "a/b%20", "*/b", "a/b*", "a/b\x00", "a/b\x7f",
    "a/b﻿", "﻿a/b", "ａ/b", "٣/b", "a/٣", "a/b ", "a/b\ud800",
    "a/b/c/d", "https://github.com/a/b", "a/b.git ", "a,b/c", "a/b;", "a/b'", 'a/b"', "a/b+c", "a/b~",
    "a/b=", "a/b!", "a/b$", "a/b&", "a/b(", "a/b)", "a/b[", "a/b]", "a/b{", "a/b}", "a/b|", "a/b<", "a/b>",
]
BAD_TAG = [
    "", "v", "v1", "v1.2", "v1.2.3.4", "1.2.3", "V1.2.3", "v01.2.3", "v1.02.3", "v1.2.03", "v00.0.0",
    "v0.00.0", "v0.0.00", "v1.2.3-rc1", "v1.2.3+build", "v1.2.3 ", " v1.2.3", "v1.2.3\n", "\nv1.2.3",
    "v1.2.3\r", "v1.2.3\t", "v1.-2.3", "v+1.2.3", "v1..3", "v.1.2", "v1.2.", "v1.2.3.", ".1.2.3",
    "v١.٢.٣", "v１.２.３", "v1.2.3\x00", "v1,2,3", "v1_2_3", "vx.y.z",
    "v0x1.2.3", "v1.2.3rc", "v 1.2.3", "tag", "refs/tags/v1.2.3", "v1.2.3 ", "v1.2.٣",
    "v1.2.3\ud800", "v1\u0663.0.0", "v1.2\u0663.3", "v1.2.3\u0663", "v1\uff10.0.0", "v9.\u0660.0",
    "v" + "0" * 5 + ".0.0", "v1.2.3-", "vv1.2.3", "v1e3.0.0", "v1.2.0x", "v-0.0.0",
]
BAD_HEX = {}
for i, name in ((2, "commit"), (3, "sums"), (4, "tarball")):
    n = 40 if i == 2 else 64
    good = BASE[i]
    BAD_HEX[i] = [
        "", good[:-1], good + "0", good + good, "0" * (n + 1), "0" * (n - 1), good.upper(),
        good[:-1] + "A", "A" + good[1:], good[:-1] + "F", "F" * n, good[:-1] + "g", "g" + good[1:],
        good + " ", " " + good, good[:-1] + " ", "0x" + good[2:], good + "\n", "\n" + good,
        good[:-1] + "٣", good[:-1] + "０", good[:-1] + "é", good[:20] + "-" + good[21:],
        good[:20] + ":" + good[21:], good[:20] + " " + good[21:], "z" * n, "G" * n,
        good[:-1] + "\x00", good[:-1] + "\t", good[:-1] + "\r", "0" * 7, "0" * 12,
        ("0" * 40) if n == 64 else ("0" * 64), ("0" * 64) if n == 40 else ("0" * 40),
        good[:-1] + "\ud800",
    ]

invalid_cases: list = []
for v in BAD_REPO:
    invalid_cases.append((f"repository {v!r}"[:60], with_field(0, v)))
for v in BAD_TAG:
    invalid_cases.append((f"tag {v!r}"[:60], with_field(1, v)))
for i, name in ((2, "commit"), (3, "sums"), (4, "tarball")):
    for v in BAD_HEX[i]:
        invalid_cases.append((f"{name} {v!r}"[:60], with_field(i, v)))
# values of the wrong type
for i, (fname, _, _) in enumerate(FIELDS):
    for v in (None, 0, 1, True, False, [], {}, [BASE[i]], 1.5):
        invalid_cases.append((f"{fname} type {type(v).__name__} {v!r}"[:60], with_field(i, v)))

string_valid = list(valid_cases)
string_invalid = [(n, v) for n, v in invalid_cases if all(isinstance(x, str) for x in v)]


# --- statements for the readers --------------------------------------------
GOOD = template(BASE)
GOOD2 = template(("./.", "v0.0.0", "f" * 40, "0" * 64, "f" * 64))
GOOD3 = template(("a" * 100 + "/" + "b" * 100, "v" + "9" * 30 + "." + "0" + "." + "10",
                  "0123456789abcdef" * 2 + "01234567", "ab" * 32, "cd" * 32))
GOOD_LINES = GOOD.decode("ascii").split("\n")[:-1]


def lines_to_bytes(lines) -> bytes:
    return ("\n".join(lines) + "\n").encode("utf-8", "surrogatepass")


def with_line(index: int, text: str) -> bytes:
    lines = list(GOOD_LINES)
    lines[index] = text
    return lines_to_bytes(lines)


class Group:
    """A named list of reader inputs, each with a note, and an optional expectation."""

    def __init__(self, name: str, expect: str | None = None):
        self.name = name
        self.expect = expect  # "A", "R" or None
        self.items: dict = {}

    def add(self, data: bytes, note: str) -> None:
        self.items.setdefault(bytes(data), note)

    def __len__(self) -> int:
        return len(self.items)


# --- G: named malformed forms (every one must be rejected) -----------------
malformed = Group("reader rejects every malformed form 11.1 names", "R")
M = malformed.add
M(b"", "empty input")
M(b"\n", "one LF")
M(b"\n\n\n\n\n\n", "six LFs")
M(LABEL.encode() + b"\n", "label only")
M(LABEL.encode(), "label only, no LF")
M(GOOD[:-1], "missing final LF")
M(GOOD + b"\n", "extra trailing LF (blank seventh line)")
M(GOOD + b"\n\n", "two extra LFs")
M(GOOD + b"tag: v1.2.3\n", "seventh line, duplicated tag field")
M(GOOD + b"repository: a/b\n", "seventh line, repository again")
M(GOOD + b"x\n", "seventh line, junk")
M(GOOD + LABEL.encode() + b"\n", "seventh line, label again")
M(GOOD + GOOD, "two statements concatenated")
M(GOOD.replace(b"\n", b"\r\n"), "CRLF line endings")
M(GOOD.replace(b"\n", b"\r"), "CR line endings")
M(GOOD.replace(b"\n", b"\r\n", 1), "one CRLF")
M(GOOD[:-1] + b"\r\n", "CRLF on the last line")
M(b"\xef\xbb\xbf" + GOOD, "BOM before the label")
M(b"\xef\xbb\xbf", "BOM only")
M(b"\xef\xbb\xbf" + GOOD[3:], "BOM replacing the first bytes")
M(GOOD + b"\x00", "NUL after the last LF")
M(b"\x00" + GOOD, "NUL before the label")
M(GOOD.replace(b"v1.2.3", b"v1.2.\x003"), "NUL inside the tag")
M(b"\t" + GOOD, "tab before the label")
M(GOOD.replace(b"tag: v", b"tag:\tv"), "tab instead of the space")
M(GOOD.replace(b"tag: v", b"tag: \tv"), "tab after the space")
M(GOOD.replace(b"v1.2.3", b"v1.2.3\t"), "tab at end of value")
M(GOOD.replace(b"\ncommit", b"\t\ncommit"), "tab at end of a line")
M(GOOD.replace(b"tag:", b"tag :"), "space before the colon")
M(GOOD.replace(b"tag: v", b"tag:  v"), "two spaces after the colon")
M(GOOD.replace(b"tag: v", b"tag:v"), "no space after the colon")
M(GOOD.replace(b"tag: v", b"tag:   v"), "three spaces after the colon")
M(GOOD.replace(b"repository: ", b"repository:  "), "two spaces, repository")
M(GOOD.replace(b"commit: ", b"commit:  "), "two spaces, commit")
M(GOOD.replace(b"sha256sums-sha256: ", b"sha256sums-sha256:  "), "two spaces, sums")
M(GOOD.replace(b"tarball-sha256: ", b"tarball-sha256:  "), "two spaces, tarball")
M(GOOD.replace(b"v1.2.3\n", b"v1.2.3 \n"), "trailing space on tag")
M(GOOD[:-1] + b" \n", "trailing space on the last line")
M(GOOD.replace(LABEL.encode() + b"\n", LABEL.encode() + b" \n"), "trailing space on the label")
M(b" " + GOOD, "leading space before the label")
M(GOOD.replace(b"\ntag", b"\n tag"), "leading space on the tag line")
M(GOOD.replace(b"\ncommit", b"\n commit"), "leading space on the commit line")
for field in ("commit", "sha256sums-sha256", "tarball-sha256"):
    i = [f[0] for f in FIELDS].index(field)
    val = BASE[i].encode()
    M(GOOD.replace(val, val.upper()), f"uppercase hex, {field}")
    M(GOOD.replace(val, val[:-1] + b"A"), f"one uppercase digit at the end, {field}")
    M(GOOD.replace(val, b"F" + val[1:]), f"one uppercase digit at the start, {field}")
    M(GOOD.replace(val, val[:-1]), f"one digit short, {field}")
    M(GOOD.replace(val, val + b"0"), f"one digit long, {field}")
    M(GOOD.replace(val, b"0x" + val[2:]), f"0x prefix, {field}")
    M(GOOD.replace(val, b""), f"empty value, {field}")
    M(GOOD.replace(b": " + val, b":"), f"empty value, no space, {field}")
    M(GOOD.replace(b": " + val, b": "), f"empty value, with the space, {field}")
for tag in (b"v01.2.3", b"v1.02.3", b"v1.2.03", b"v00.0.0", b"v0.00.0", b"v0.0.00", b"v1.2", b"v1.2.3.4",
            b"1.2.3", b"V1.2.3", b"v1.2.3-rc1", b"v1.2.3+build", b"v-1.2.3", b"v1..3", b"v1.2.3 ",
            b" v1.2.3", b"v 1.2.3", b"v", b"", b"v0.0.0-0", b"v00001.2.3", b"v1.2.3.", b"v1.2.3rc1"):
    M(GOOD.replace(b"v1.2.3", tag), f"tag {tag!r}")
for repo in (b"a", b"a/", b"/b", b"a/b/c", b"a//b", b"a b/c", b"a/b ", b"a" * 101 + b"/b", b"a/" + b"b" * 101,
             b"a:b/c", b"a\\b", b"", b"/", b"a/b/", b"\xc3\xa9/b", b"a/b\xff"):
    M(GOOD.replace(REPO.encode(), repo), f"repository {repo[:40]!r}")
for sep, label in ((b"\xc2\x85", "NEL"), (b"\xe2\x80\xa8", "U+2028"), (b"\x0b", "VT"), (b"\x0c", "FF"),
                   (b"\x1c", "FS"), (b"\x1d", "GS"), (b"\x1e", "RS")):
    M(GOOD.replace(b"\ntag", sep + b"\ntag"), f"{label} before a line break")
    M(GOOD.replace(b"\ntag", b"\n" + sep + b"tag"), f"{label} at the start of a line")
M(GOOD.replace(b"v1.2.3", "v١.٢.٣".encode()), "Arabic-Indic digits in the tag")
M(GOOD.replace(b"v1.2.3", "v１.２.３".encode()), "fullwidth digits in the tag")
M(GOOD.replace(REPO.encode(), "٣/b".encode()), "Arabic-Indic digit in the repository")
M(GOOD.replace(REPO.encode(), "café/b".encode()), "e-acute in the repository")
M(GOOD.replace(REPO.encode(), "café/b".encode("latin-1")), "e-acute as one Latin-1 byte")
M(GOOD.replace(b"0123456789abcdef0123456789abcdef01234567", b"0123456789abcdef0123456789abcdef0123456\xb7"),
  "high byte in the commit")
M(GOOD.replace(b"\n", b"\x7f\n", 1), "DEL at end of the label line")
M(GOOD.replace(b"\n", b"\x1f\n", 1), "unit separator at end of the label line")
M(GOOD.replace(b"\n", b"\x01\n", 1), "SOH at end of the label line")
M(GOOD.replace(b"\n", b"\n\n", 1), "blank line after the label")
for i in range(1, 6):
    M(GOOD.replace(GOOD_LINES[i].encode() + b"\n", b"\n" + GOOD_LINES[i].encode() + b"\n"), f"blank line before line {i + 1}")
    M(GOOD.replace(GOOD_LINES[i].encode() + b"\n", GOOD_LINES[i].encode() + b"\n\n"), f"blank line after line {i + 1}")
M(GOOD.replace(b"\n", b"\n\n"), "every line followed by a blank line")
for lab in (b"Keymaker release statement v1", b"KEYMAKER RELEASE STATEMENT V1", b"keymaker release statement v2",
            b"keymaker release statement v0", b"keymaker release statement", b"keymaker release statement v1 ",
            b" keymaker release statement v1", b"keymaker release statement v1.0", b"keymaker  release statement v1",
            b"keymaker release statement v10", b"keymaker release statement v", b"", b"keymaker release statement v1\xc2\xa0",
            b"keymaker-release-statement-v1", b"keymaker release statement v1:", b"# keymaker release statement v1",
            b"keymaker release statement v1\x00", b"keymaker release statement v1\t", b"keymaker release statement vl"):
    M(GOOD.replace(LABEL.encode(), lab, 1), f"label {lab!r}")
M(b"tag: v1.2.3\n" + GOOD, "a field line before the label")
M(b"\n".join(GOOD.split(b"\n")[1:]), "label removed")
for i in range(1, 6):
    M(lines_to_bytes(GOOD_LINES[:i] + GOOD_LINES[i + 1:]), f"field {FIELDS[i - 1][0]} missing")
    M(lines_to_bytes(GOOD_LINES[:i + 1] + [GOOD_LINES[i]] + GOOD_LINES[i + 1:]), f"field {FIELDS[i - 1][0]} duplicated in place")
    M(lines_to_bytes(GOOD_LINES + [GOOD_LINES[i]]), f"field {FIELDS[i - 1][0]} repeated at the end")
    if i < 5:
        M(lines_to_bytes(GOOD_LINES[:i] + GOOD_LINES[i + 1:] + [GOOD_LINES[i]]), f"field {FIELDS[i - 1][0]} moved to the end")
for i in range(1, 5):
    swapped = list(GOOD_LINES)
    swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
    M(lines_to_bytes(swapped), f"fields {i} and {i + 1} swapped")
swapped = list(GOOD_LINES)
swapped[0], swapped[1] = swapped[1], swapped[0]
M(lines_to_bytes(swapped), "label and repository swapped")
# a hash value placed under the wrong hash name is the same length, so only the name can catch it
M(with_line(5, "tarball-sha256: " + SUMS).replace(b"tarball-sha256", b"sha256sums-sha256"), "both hash lines named alike")
M(with_line(3, "commit: " + SUMS), "64 digits under commit")
M(with_line(4, "sha256sums-sha256: " + COMMIT), "40 digits under sha256sums-sha256")
for name in ("Repository", "REPOSITORY", "repo", "repositories", "repository_", "repository-", "repositoryx", "repositor",
             "sha256sums_sha256", "sha256sums-sha-256", "sha256sums", "SHA256SUMS-SHA256", "tarball_sha256",
             "tarball-sha-256", "tarball", "Tag", "TAG", "tags", "ta", "Commit", "commit-id", "sha"):
    for i, (real, _, _) in enumerate(FIELDS, start=1):
        if name.lower().startswith(real[:3]) or real.startswith(name[:3].lower()):
            M(GOOD.replace(f"\n{real}: ".encode(), f"\n{name}: ".encode()), f"field name {name!r} for {real}")
M(GOOD.replace(b"repository:", b"repository"), "no colon on the repository line")
M(GOOD.replace(b"tag: v1.2.3", b"tag v1.2.3"), "no colon on the tag line")
M(GOOD.replace(b"tag: v1.2.3", b"tag=v1.2.3"), "equals sign for colon")
M(GOOD.replace(b"tag: v1.2.3", b"tag: : v1.2.3"), "extra colon")
M(GOOD.replace(b"tag: v1.2.3", b"tag: v1.2.3:"), "colon after the value")
M(GOOD.replace(b"tag: v1.2.3", b"tag:: v1.2.3"), "double colon")
M(GOOD.replace(b"tag: v1.2.3", b"tag: \"v1.2.3\""), "quoted value")
M(GOOD.replace(b"tag: v1.2.3", b"tag: v1.2.3 # comment"), "trailing comment")
M(GOOD.replace(b"tag: v1.2.3", b"tag: 'v1.2.3'"), "single-quoted value")
M(lines_to_bytes(GOOD_LINES[:5]), "five lines")
M(lines_to_bytes(GOOD_LINES[:4]), "four lines")
M(lines_to_bytes(GOOD_LINES + GOOD_LINES[1:]), "eleven lines")
M(lines_to_bytes(GOOD_LINES * 17), "a hundred lines")
M(lines_to_bytes([GOOD_LINES[0]] + GOOD_LINES[1:]) + b"x", "junk after the last LF")
M(GOOD + b" ", "space after the last LF")
M(GOOD + b"\r", "CR after the last LF")
M(GOOD + b"\xef\xbb\xbf", "BOM after the last LF")
M(GOOD.replace(b"\n", b"\n \n", 1), "line of one space")
for perm in itertools.permutations(range(1, 6)):
    if perm != (1, 2, 3, 4, 5):
        M(lines_to_bytes([GOOD_LINES[0]] + [GOOD_LINES[i] for i in perm]), f"field permutation {perm}")

# --- G: every byte value appended and prepended ----------------------------
framing = Group("reader agrees on every byte value prepended and appended")
for b in range(256):
    framing.add(bytes([b]) + GOOD, f"prepend 0x{b:02x}")
    framing.add(GOOD + bytes([b]), f"append 0x{b:02x}")
    framing.add(GOOD[:-1] + bytes([b]) + b"\n", f"insert 0x{b:02x} before the last LF")
    framing.add(GOOD[:-1] + bytes([b]), f"last LF replaced by 0x{b:02x}")
    framing.add(GOOD.replace(b"\n", bytes([b]), 1), f"first LF replaced by 0x{b:02x}")
    framing.add(GOOD.replace(b": ", b":" + bytes([b]), 1), f"space after the first colon replaced by 0x{b:02x}")

# --- G: line structure ------------------------------------------------------
structure = Group("reader agrees on line-structure edits")
for n in range(len(GOOD) + 1):
    structure.add(GOOD[:n], f"truncated to {n} bytes")
for perm in itertools.permutations(range(6)):
    structure.add(lines_to_bytes([GOOD_LINES[i] for i in perm]), f"line permutation {perm}")
for i in range(6):
    for j in range(7):
        structure.add(lines_to_bytes(GOOD_LINES[:j] + [GOOD_LINES[i]] + GOOD_LINES[j:]), f"line {i} duplicated at {j}")
    structure.add(lines_to_bytes(GOOD_LINES[:i] + GOOD_LINES[i + 1:]), f"line {i} deleted")
for j in range(7):
    structure.add(lines_to_bytes(GOOD_LINES[:j] + [""] + GOOD_LINES[j:]), f"blank line at {j}")
for sep_name, sep in (("CR", b"\r"), ("CRLF", b"\r\n"), ("space", b" "), ("tab", b"\t"), ("NUL", b"\x00"),
                      ("VT", b"\x0b"), ("FF", b"\x0c"), ("NEL", b"\xc2\x85"), ("U+2028", b"\xe2\x80\xa8"),
                      ("LFLF", b"\n\n"), ("empty", b"")):
    positions = [i for i, byte in enumerate(GOOD) if byte == 0x0A]
    for k, pos in enumerate(positions):
        structure.add(GOOD[:pos] + sep + GOOD[pos + 1:], f"LF {k} replaced by {sep_name}")
    structure.add(GOOD.replace(b"\n", sep), f"every LF replaced by {sep_name}")
for base_name, base in (("GOOD2", GOOD2), ("GOOD3", GOOD3)):
    for n in range(len(base) + 1):
        structure.add(base[:n], f"{base_name} truncated to {n} bytes")

# --- G: single-byte mutations ----------------------------------------------
HOSTILE_FULL = [0x00, 0x01, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x1F, 0x20, 0x21, 0x2B, 0x2D, 0x2E, 0x2F, 0x30,
                0x31, 0x39, 0x3A, 0x40, 0x41, 0x46, 0x47, 0x5A, 0x5F, 0x60, 0x61, 0x66, 0x67, 0x76, 0x7A, 0x7E,
                0x7F, 0x80, 0xA0, 0xBB, 0xBF, 0xC2, 0xEF, 0xFF]
HOSTILE_SHORT = [0x00, 0x09, 0x0A, 0x0D, 0x20, 0x30, 0x3A, 0x41, 0x61, 0x7F, 0x80, 0xFF, 0x2D, 0x2F, 0x67, 0x66]
mutation = Group("reader agrees on byte replace, insert and delete at every position")
for base_name, base, hostile in (("GOOD", GOOD, HOSTILE_FULL), ("GOOD2", GOOD2, HOSTILE_SHORT), ("GOOD3", GOOD3, HOSTILE_SHORT)):
    for i in range(len(base)):
        mutation.add(base[:i] + base[i + 1:], f"{base_name}: delete byte {i}")
        for h in hostile:
            mutation.add(base[:i] + bytes([h]) + base[i + 1:], f"{base_name}: replace byte {i} with 0x{h:02x}")
            mutation.add(base[:i] + bytes([h]) + base[i:], f"{base_name}: insert 0x{h:02x} before byte {i}")
    for h in hostile:
        mutation.add(base + bytes([h]), f"{base_name}: append 0x{h:02x}")

fuzz = Group("reader agrees on seeded multi-edit fuzz")
ALPHA = list(b"0123456789abcdefABCDEF:/ .-_vxg\n\r\t") + [0, 0x7F, 0x80, 0xFF, 0xEF, 0xBB, 0xBF]
for k in range(6000):
    data = bytearray(rng.choice((GOOD, GOOD, GOOD2, GOOD3)))
    notes = []
    for _ in range(rng.randrange(1, 5)):
        pos = rng.randrange(len(data) + 1)
        b = rng.choice(ALPHA) if rng.random() < 0.7 else rng.randrange(256)
        op = rng.choice("rid")
        if op == "r" and pos < len(data):
            data[pos] = b
        elif op == "i":
            data.insert(pos, b)
        elif op == "d" and pos < len(data):
            del data[pos]
        notes.append(f"{op}@{pos}:{b:02x}")
    fuzz.add(bytes(data), "fuzz " + " ".join(notes))

# --- G: valid and invalid field values through the reader ------------------
valid_stmt = Group("reader accepts every valid statement, with the same fields", "A")
invalid_stmt = Group("reader rejects every invalid field value", "R")
valid_expected: dict = {}
for note, vals in string_valid:
    data = template(vals)
    valid_stmt.add(data, note)
    valid_expected[data] = vals
for note, vals in string_invalid:
    invalid_stmt.add(template(vals), note)

parse_groups = [malformed, valid_stmt, invalid_stmt, structure, framing, mutation, fuzz]

# ---------------------------------------------------------------------------
# Run both sides
# ---------------------------------------------------------------------------

build_inputs = [vals for _, vals in valid_cases] + [vals for _, vals in invalid_cases]
build_notes = [n for n, _ in valid_cases] + [n for n, _ in invalid_cases]
n_valid = len(valid_cases)

parse_inputs: list = []
parse_slices: dict = {}
for g in parse_groups:
    start = len(parse_inputs)
    parse_inputs.extend(g.items.keys())
    parse_slices[g.name] = (start, len(parse_inputs))
tarball_tags = [BASE[1]] + [vals[1] for _, vals in valid_cases] + BAD_TAG

js_build, js_parse, js_tarball = run_js([js_values(v) for v in build_inputs], parse_inputs, tarball_tags)
report("javascript implementation loads", True)

py_build_out = [py_build(v) for v in build_inputs]
py_parse_out = [py_parse(d) for d in parse_inputs]
py_tarball_out = [py_tarball(t) for t in tarball_tags]


def hexline(data: bytes) -> str:
    return data.hex() if len(data) <= 400 else data[:400].hex() + f"...({len(data)} bytes)"


def judge(name: str, rows: list) -> None:
    """rows: (note, input description, py outcome, js outcome, expected or None). Reports one line."""
    bad = []
    for note, desc, py, js, expect in rows:
        problem = None
        if kind(py) == "X" or kind(js) == "X":
            problem = "a side crashed"
        elif not same(py, js):
            problem = "disagree"
        elif expect is not None:
            if expect[0] != kind(py):
                problem = f"both {show(py)[:6]} but expected {expect[0]}"
            elif expect[0] == "A" and expect[1] != py[1]:
                problem = "both accepted but not with the expected fields"
            elif expect[0] == "B" and expect[1] != py[1]:
                problem = "both emitted the same bytes but not the form 11.1 shows"
        if problem:
            bad.append(f"{problem}: {note} | input {desc} | python: {show(py)} | js: {show(js)}")
    if not bad:
        report(f"{name} ({len(rows)} cases)", True)
    else:
        report(f"{name}: {len(bad)} of {len(rows)} cases", False, bad)


# 1. writer bytes, library -----------------------------------------------------
rows = []
for i in range(n_valid):
    vals = build_inputs[i]
    rows.append((build_notes[i], repr(vals)[:160], py_build_out[i], js_build[i], ("B", template(vals))))
judge("writer bytes: library builders emit identical bytes, equal to the 11.1 form", rows)

# 2. writer refusal, library ---------------------------------------------------
rows = []
for i in range(n_valid, len(build_inputs)):
    rows.append((build_notes[i], repr(build_inputs[i])[:160], py_build_out[i], js_build[i], ("R", "")))
judge("writer refusal: both builders refuse every invalid input", rows)

# 3. each writer holds itself to its reader ------------------------------------
data_to_row = {}
for g in (valid_stmt, invalid_stmt):
    start, end = parse_slices[g.name]
    for k, d in enumerate(parse_inputs[start:end]):
        data_to_row[d] = start + k
rows = []
for side, b_out, p_out in (("python", py_build_out, py_parse_out), ("js", js_build, js_parse)):
    for i, vals in enumerate(build_inputs):
        if not all(isinstance(x, str) for x in vals):
            continue
        row = data_to_row.get(template(vals))
        if row is None:
            continue
        b, p = b_out[i], p_out[row]
        if kind(b) == "X" or kind(p) == "X":
            rows.append((f"{side}: {build_notes[i]}", repr(vals)[:160], ("R", ""), ("X", "crash"), None))
            continue
        rows.append((f"{side}: {build_notes[i]}", repr(vals)[:160],
                     ("R", "") if kind(b) == "R" else ("A", ()),
                     ("R", "") if kind(p) == "R" else ("A", ()), None))
judge("writer holds itself to its reader: builder accepts exactly what the reader accepts", rows)

# 4. tarball name --------------------------------------------------------------
rows = []
for k, tag in enumerate(tarball_tags):
    py, js = py_tarball_out[k], js_tarball[k]
    valid = k <= n_valid
    expect = ("B", f"keymaker-{tag}.tar.gz".encode()) if valid else ("R", "")
    rows.append((f"tarball name for tag {tag!r}"[:70], repr(tag)[:80], py, js, expect))
judge("tarball name: derived from the tag identically, refused for a bad tag", rows)

# 5..11 readers ----------------------------------------------------------------
accepted_in_mutation = rejected_in_mutation = 0
for g in parse_groups:
    start, end = parse_slices[g.name]
    rows = []
    notes = list(g.items.values())
    for k in range(start, end):
        data = parse_inputs[k]
        py, js = py_parse_out[k], js_parse[k]
        expect = None
        if g.expect == "R":
            expect = ("R", "")
        elif g.expect == "A":
            expect = ("A", valid_expected[data])
        rows.append((notes[k - start], hexline(data), py, js, expect))
    if g is mutation or g is fuzz or g is structure or g is framing:
        acc = sum(1 for r in rows if kind(r[2]) == "A")
        rej = sum(1 for r in rows if kind(r[2]) == "R")
        if acc == 0 or rej == 0:
            report(f"{g.name}: corpus is not vacuous", False,
                   [f"python accepted {acc} and rejected {rej}; the corpus must exercise both"])
    judge(g.name, rows)

# ---------------------------------------------------------------------------
# CLIs, with real files
# ---------------------------------------------------------------------------

PY_CLI = [sys.executable, str(PY_PATH), "build"]
JS_CLI = [NODE, str(JS_PATH), "build"]


def run_cli(cmd: list):
    try:
        cp = subprocess.run(cmd, capture_output=True, timeout=60)
        return (cp.returncode, cp.stdout, cp.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""])
    except BaseException as e:  # noqa: BLE001
        return (-1, b"", [f"{type(e).__name__}: {e}"])


tmp = Path(tempfile.mkdtemp(prefix="pq-crosstest-"))
try:
    blob = bytes(range(256)) * 4
    big = bytes((i * 7 + (i >> 8)) & 0xFF for i in range(3 * 1024 * 1024))
    file_pairs = []
    for k, (mname, mdata, tname, tdata) in enumerate((
        ("SHA256SUMS", b"abc  keymaker-v1.2.3.tar.gz\n", "keymaker-v1.2.3.tar.gz", blob),
        ("manifest", b"", "tarball", b""),
        ("a b c", blob, "x", b"\n"),
        ("SHA256SUMS.txt", b"\xef\xbb\xbf\r\n\x00", "keymaker-v0.0.0.tar.gz", big),
        ("m", b"one line, no LF", "t.bin", bytes(range(255, -1, -1))),
        ("SHA256SUMS", big, "release", b"\x00" * 1000),
    )):
        mpath, tpath = tmp / f"{k}-{mname}", tmp / f"{k}-{tname}"
        mpath.write_bytes(mdata)
        tpath.write_bytes(tdata)
        file_pairs.append((mpath, tpath, hashlib.sha256(mdata).hexdigest(), hashlib.sha256(tdata).hexdigest()))

    cli_valid = []
    # A repository beginning with "-" has a group of its own, below.
    pool = [v for _, v in valid_cases if not v[0].startswith("-")]
    pool = pool[:40] + pool[-12:]
    for k, vals in enumerate(pool):
        mpath, tpath, msha, tsha = file_pairs[k % len(file_pairs)]
        cli_valid.append((vals[:3], mpath, tpath, msha, tsha))

    def cli_pair(repo, tag, commit, mpath, tpath):
        flags = ["--repository", repo, "--tag", tag, "--commit", commit, "--manifest", str(mpath), "--tarball", str(tpath)]
        return run_cli(PY_CLI + flags), run_cli(JS_CLI + flags)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(cli_pair, v[0], v[1], v[2], m, t) for v, m, t, _, _ in cli_valid]
        valid_out = [f.result() for f in futs]
    rows = []
    for (vals, m, t, msha, tsha), (py, js) in zip(cli_valid, valid_out):
        want = template((vals[0], vals[1], vals[2], msha, tsha))
        desc = repr(vals)[:100]

        def to_outcome(r):
            return ("B", r[1]) if r[0] == 0 else ("F", f"exit {r[0]}: {r[2][0][:80]}")
        rows.append((f"CLI {desc}", f"files {m.name!r} {t.name!r}", to_outcome(py), to_outcome(js), ("B", want)))
    judge("writer bytes: both CLIs emit identical bytes, equal to the 11.1 form", rows)

    # CLI refusal: same non-zero status, nothing on stdout
    mpath, tpath, _, _ = file_pairs[0]
    missing = tmp / "does-not-exist"
    cli_invalid = [
        ("tag v01.2.3", (REPO, "v01.2.3", COMMIT, mpath, tpath)),
        ("tag v1.2.3-rc1", (REPO, "v1.2.3-rc1", COMMIT, mpath, tpath)),
        ("tag with trailing space", (REPO, "v1.2.3 ", COMMIT, mpath, tpath)),
        ("tag empty", (REPO, "", COMMIT, mpath, tpath)),
        ("repository without slash", ("owner", TAG, COMMIT, mpath, tpath)),
        ("repository with two slashes", ("a/b/c", TAG, COMMIT, mpath, tpath)),
        ("repository part of 101", ("a" * 101 + "/b", TAG, COMMIT, mpath, tpath)),
        ("repository trailing space", (REPO + " ", TAG, COMMIT, mpath, tpath)),
        ("repository non-ASCII", ("café/b", TAG, COMMIT, mpath, tpath)),
        ("repository empty", ("", TAG, COMMIT, mpath, tpath)),
        ("commit uppercase", (REPO, TAG, COMMIT.upper(), mpath, tpath)),
        ("commit 39 digits", (REPO, TAG, COMMIT[:-1], mpath, tpath)),
        ("commit 64 digits", (REPO, TAG, SUMS, mpath, tpath)),
        ("commit empty", (REPO, TAG, "", mpath, tpath)),
        ("manifest missing", (REPO, TAG, COMMIT, missing, tpath)),
        ("tarball missing", (REPO, TAG, COMMIT, mpath, missing)),
        ("manifest is a directory", (REPO, TAG, COMMIT, tmp, tpath)),
        ("tarball is a directory", (REPO, TAG, COMMIT, mpath, tmp)),
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(cli_pair, *args) for _, args in cli_invalid]
        invalid_out = [f.result() for f in futs]
    rows = []
    for (note, args), (py, js) in zip(cli_invalid, invalid_out):
        def to_refusal(r):
            if r[0] > 0 and r[1] == b"":
                return ("R", f"exit {r[0]}")
            return ("F", f"exit {r[0]} with {len(r[1])} bytes on stdout: {r[2][0][:60]}")
        pr, jr = to_refusal(py), to_refusal(js)
        # Same exit status as well: 11.1 asks readers to agree on it, and a
        # pair of CLIs that exit differently on the same refusal is a defect.
        if kind(pr) == "R" and kind(jr) == "R" and py[0] != js[0]:
            pr = ("F", f"exit {py[0]} but the other CLI exits {js[0]}")
        rows.append((f"CLI {note}", repr(args[:3])[:100], pr, jr, ("R", "")))
    judge("writer refusal: both CLIs refuse every invalid input, same status, empty stdout", rows)

    # A repository the pattern allows but that begins with "-". Both CLIs
    # must build it; argparse reads such a value as a flag.
    rows = []
    mpath, tpath, msha, tsha = file_pairs[0]
    for repo in ("-owner/name", "owner/-name", "-/-", "--/--", "-x/y"):
        py, js = cli_pair(repo, TAG, COMMIT, mpath, tpath)
        want = template((repo, TAG, COMMIT, msha, tsha))

        def to_outcome2(r):
            return ("B", r[1]) if r[0] == 0 else ("F", f"exit {r[0]}: {r[2][0][:80]}")
        rows.append((f"CLI repository {repo!r}", repr(repo), to_outcome2(py), to_outcome2(js), ("B", want)))
    judge("writer bytes: both CLIs accept a valid repository that begins with a hyphen", rows)

    # Node reports the main module by its real path and argv[1] by the path it
    # was given. A script that compares the two without resolving links exits 0
    # with no output when started through a symlink, and an empty statement
    # with exit 0 looks like a statement. Started that way it must still build
    # the same bytes and still refuse.
    link = tmp / "linked-pq-statement.mjs"
    link.symlink_to(JS_PATH)
    mpath, tpath, msha, tsha = file_pairs[0]
    flags = ["--repository", REPO, "--tag", TAG, "--commit", COMMIT, "--manifest", str(mpath), "--tarball", str(tpath)]
    built = run_cli([NODE, str(link), "build"] + flags)
    want = template((REPO, TAG, COMMIT, msha, tsha))
    report("JS CLI through a symlink: builds the same statement bytes",
           built[0] == 0 and built[1] == want, [f"exit {built[0]}, {len(built[1])} bytes on stdout, stderr {built[2][0][:80]!r}"])
    bare = run_cli([NODE, str(link)])
    report("JS CLI through a symlink: no subcommand is still a usage error (exit 2, empty stdout)",
           bare[0] == 2 and bare[1] == b"" and "usage" in bare[2][0], [f"exit {bare[0]}, {len(bare[1])} bytes on stdout, stderr {bare[2][0][:80]!r}"])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

failed = sum(1 for _, ok in results if not ok)
print(f"\n{len(results)} checks, {failed} failed")
sys.exit(1 if failed else 0)
