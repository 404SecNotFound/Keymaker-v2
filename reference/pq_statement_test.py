#!/usr/bin/env python3
"""
Self-test for reference/pq_statement.py (docs/PQ-RELEASE-SIGNATURE.md 11.1).

Run with:  python3 reference/pq_statement_test.py

Prints one "ok" or "FAIL" line per check and a final count; exits non-zero if
any check failed.

Rejection checks assert the *rule named in the message*, not merely that
something raised. A statement that breaks two rules is rejected either way, so
"it raised" cannot tell whether the rule under test is the one doing the work;
the message can. That is what lets a negative control (relax one rule, watch
this suite fail) bite instead of being masked by a neighbouring rule.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import pq_statement as pq  # noqa: E402

CLI = [sys.executable, str(HERE / "pq_statement.py")]

REPO = "404SecNotFound/Keymaker-v2"
TAG = "v1.2.3"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
SUMS = "0123456789abcdef" * 4
TARBALL = "fedcba9876543210" * 4

# The exact bytes for the inputs above, written out by hand.
EXPECTED = (
    b"keymaker release statement v1\n"
    b"repository: 404SecNotFound/Keymaker-v2\n"
    b"tag: v1.2.3\n"
    b"commit: 0123456789abcdef0123456789abcdef01234567\n"
    b"sha256sums-sha256: "
    b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
    b"tarball-sha256: "
    b"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n"
)

GOOD_LINES = EXPECTED.decode("ascii").split("\n")[:-1]

results: list = []


def check(name: str, ok: bool) -> None:
    results.append((name, bool(ok)))
    print(f"{'ok' if ok else 'FAIL'}  {name}")


def lines_to_bytes(lines: list) -> bytes:
    return ("\n".join(lines) + "\n").encode("ascii")


def with_line(index: int, text: str) -> bytes:
    lines = list(GOOD_LINES)
    lines[index] = text
    return lines_to_bytes(lines)


def parse_rejects(name: str, data: bytes, rule: str) -> None:
    """data must be rejected, with `rule` in the message."""
    try:
        pq.parse_statement(data)
    except pq.StatementError as e:
        check(f"parse rejects {name} [{rule}]", rule in str(e))
    except Exception as e:  # a crash is a failed check, not an abort
        check(f"parse rejects {name} [{rule}] (raised {type(e).__name__})", False)
    else:
        check(f"parse rejects {name} [{rule}]", False)


def build_rejects(name: str, rule: str, **overrides: object) -> None:
    kwargs = dict(
        repository=REPO, tag=TAG, commit=COMMIT,
        sha256sums_sha256=SUMS, tarball_sha256=TARBALL,
    )
    kwargs.update(overrides)
    try:
        pq.build_statement(**kwargs)  # type: ignore[arg-type]
    except pq.StatementError as e:
        check(f"build rejects {name} [{rule}]", rule in str(e))
    except Exception as e:
        check(f"build rejects {name} [{rule}] (raised {type(e).__name__})", False)
    else:
        check(f"build rejects {name} [{rule}]", False)


def run(args: list) -> subprocess.CompletedProcess:
    return subprocess.run(CLI + args, capture_output=True)


# ---------------------------------------------------------------------------
# Round trip and exact bytes
# ---------------------------------------------------------------------------

built = pq.build_statement(REPO, TAG, COMMIT, SUMS, TARBALL)
check("build gives the exact expected bytes", built == EXPECTED)
check("build returns bytes", isinstance(built, bytes))
check("expected bytes are six lines, final LF, no more",
      EXPECTED.count(b"\n") == 6 and EXPECTED.endswith(b"\n")
      and not EXPECTED.endswith(b"\n\n"))
parsed = pq.parse_statement(EXPECTED)
check("parse returns the five fields",
      parsed == {"repository": REPO, "tag": TAG, "commit": COMMIT,
                 "sha256sums_sha256": SUMS, "tarball_sha256": TARBALL})
check("round trip: build(parse(x)) == x",
      pq.build_statement(**parsed) == EXPECTED)
check("build is deterministic",
      pq.build_statement(REPO, TAG, COMMIT, SUMS, TARBALL) == built)
check("tarball_name derives from the tag", pq.tarball_name(TAG) == "keymaker-v1.2.3.tar.gz")
check("StatementError is a ValueError", issubclass(pq.StatementError, ValueError))
check("parse accepts a bytearray", pq.parse_statement(bytearray(EXPECTED)) == parsed)

for good_tag in ("v0.0.0", "v10.20.30", "v1.0.0", "v0.10.0", "v123456.0.7"):
    try:
        pq.build_statement(REPO, good_tag, COMMIT, SUMS, TARBALL)
        ok = True
    except pq.StatementError:
        ok = False
    check(f"build accepts tag {good_tag}", ok)

for good_repo in ("a/b", "A-b_c.d/e.f-g_1", ".github/x", "o" * 100 + "/" + "n" * 100):
    try:
        pq.build_statement(good_repo, TAG, COMMIT, SUMS, TARBALL)
        ok = True
    except pq.StatementError:
        ok = False
    check(f"build accepts repository {good_repo[:24]}", ok)

# ---------------------------------------------------------------------------
# Reader rejections: bytes and layout
# ---------------------------------------------------------------------------

parse_rejects("empty input", b"", "final LF")
parse_rejects("a seventh line", EXPECTED + b"extra: x\n", "line count")
parse_rejects("a fifth-line-only statement (five lines)",
              lines_to_bytes(GOOD_LINES[:5]), "line count")
parse_rejects("missing final LF", EXPECTED[:-1], "final LF")
parse_rejects("extra trailing LF", EXPECTED + b"\n", "blank line")
parse_rejects("a blank line in the middle",
              lines_to_bytes(GOOD_LINES[:2] + [""] + GOOD_LINES[2:]), "blank line")
parse_rejects("a leading blank line",
              b"\n" + EXPECTED, "blank line")
parse_rejects("CR LF line endings", EXPECTED.replace(b"\n", b"\r\n"), "CR")
parse_rejects("a lone CR inside a value",
              EXPECTED.replace(b"v1.2.3", b"v1.2.3\r"), "CR")
parse_rejects("a BOM", b"\xef\xbb\xbf" + EXPECTED, "byte order mark")
parse_rejects("non-ASCII in the repository",
              EXPECTED.replace(b"404SecNotFound", b"404Sec\xc3\xa9NotFound"),
              "ASCII")
parse_rejects("a Latin-1 byte", EXPECTED.replace(b"Keymaker", b"Keymak\xe9r"), "ASCII")
parse_rejects("a tab in a value", EXPECTED.replace(b"v1.2.3", b"v1.\t2.3"), "tab")
parse_rejects("a tab after the colon",
              EXPECTED.replace(b"tag: v1.2.3", b"tag:\tv1.2.3"), "tab")
parse_rejects("a NUL byte", EXPECTED.replace(b"v1.2.3", b"v1.2\x003"), "ASCII")
parse_rejects("a DEL byte", EXPECTED.replace(b"v1.2.3", b"v1.2\x7f3"), "ASCII")

# ---------------------------------------------------------------------------
# Reader rejections: first line
# ---------------------------------------------------------------------------

parse_rejects("a wrong first line", with_line(0, "keymaker release statement v2"),
              "domain label")
parse_rejects("a first line with a trailing space",
              with_line(0, "keymaker release statement v1 "), "domain label")
parse_rejects("a first line with a leading space",
              with_line(0, " keymaker release statement v1"), "domain label")
parse_rejects("a first line in capitals",
              with_line(0, "Keymaker release statement v1"), "domain label")
parse_rejects("a first line with a suffix",
              with_line(0, "keymaker release statement v1x"), "domain label")
parse_rejects("a field line where the label belongs",
              lines_to_bytes(GOOD_LINES[1:] + [GOOD_LINES[0]]), "domain label")

# ---------------------------------------------------------------------------
# Reader rejections: separators, names, order
# ---------------------------------------------------------------------------

parse_rejects("two spaces after a colon", with_line(2, "tag:  v1.2.3"), "two spaces")
parse_rejects("two spaces after the last colon",
              with_line(5, "tarball-sha256:  " + TARBALL), "two spaces")
parse_rejects("no space after a colon", with_line(2, "tag:v1.2.3"), "separator")
parse_rejects("a space before the colon", with_line(2, "tag : v1.2.3"), "field name")
parse_rejects("a trailing space after a value", with_line(2, "tag: v1.2.3 "), "tag rule")
parse_rejects("a line with no colon", with_line(2, "tag v1.2.3"), "field syntax")
parse_rejects("a wrong field name", with_line(2, "version: v1.2.3"), "field name")
parse_rejects("a capitalised field name", with_line(2, "Tag: v1.2.3"), "field name")
parse_rejects("a field name with underscores",
              with_line(4, "sha256sums_sha256: " + SUMS), "field name")
parse_rejects("tag and commit swapped",
              lines_to_bytes([GOOD_LINES[0], GOOD_LINES[1], GOOD_LINES[3],
                              GOOD_LINES[2], GOOD_LINES[4], GOOD_LINES[5]]),
              "field order")
parse_rejects("the two hash lines swapped",
              lines_to_bytes(GOOD_LINES[:4] + [GOOD_LINES[5], GOOD_LINES[4]]),
              "field order")
parse_rejects("a duplicated field replacing another",
              lines_to_bytes(GOOD_LINES[:3] + [GOOD_LINES[2]] + GOOD_LINES[4:]),
              "field order")
parse_rejects("a duplicated field as a seventh line",
              EXPECTED + GOOD_LINES[2].encode() + b"\n", "line count")
parse_rejects("a missing field (tag dropped)",
              lines_to_bytes(GOOD_LINES[:2] + GOOD_LINES[3:]), "line count")
parse_rejects("a missing field with another line added in its place",
              lines_to_bytes(GOOD_LINES[:2] + GOOD_LINES[3:] + ["notes: none"]),
              "field")

# ---------------------------------------------------------------------------
# Reader rejections: values
# ---------------------------------------------------------------------------

parse_rejects("uppercase hex in commit",
              with_line(3, "commit: " + COMMIT.upper()), "lowercase hex")
parse_rejects("one uppercase digit in sha256sums-sha256",
              with_line(4, "sha256sums-sha256: " + "A" + SUMS[1:]), "lowercase hex")
parse_rejects("one uppercase digit in tarball-sha256",
              with_line(5, "tarball-sha256: " + TARBALL[:-1] + "F"), "lowercase hex")
parse_rejects("a non-hex letter in commit",
              with_line(3, "commit: " + "g" + COMMIT[1:]), "lowercase hex")
parse_rejects("a short commit (39)", with_line(3, "commit: " + COMMIT[:-1]), "hex length")
parse_rejects("a long commit (41)", with_line(3, "commit: " + COMMIT + "0"), "hex length")
parse_rejects("a 64-digit commit",
              with_line(3, "commit: " + SUMS), "hex length")
parse_rejects("a short sha256sums-sha256 (63)",
              with_line(4, "sha256sums-sha256: " + SUMS[:-1]), "hex length")
parse_rejects("a long sha256sums-sha256 (65)",
              with_line(4, "sha256sums-sha256: " + SUMS + "0"), "hex length")
parse_rejects("a 40-digit tarball-sha256",
              with_line(5, "tarball-sha256: " + COMMIT), "hex length")
parse_rejects("a 0x prefix on a hash",
              with_line(4, "sha256sums-sha256: 0x" + SUMS[:-2]), "lowercase hex")
parse_rejects("an empty commit", with_line(3, "commit: "), "empty value")
parse_rejects("an empty tag", with_line(2, "tag: "), "empty value")
parse_rejects("an empty repository", with_line(1, "repository: "), "empty value")
parse_rejects("an empty tarball hash", with_line(5, "tarball-sha256: "), "empty value")

for bad, why in (
    ("v01.2.3", "leading zero major"),
    ("v1.02.3", "leading zero minor"),
    ("v1.2.03", "leading zero patch"),
    ("v00.0.0", "double zero"),
    ("1.2.3", "no v"),
    ("V1.2.3", "capital V"),
    ("v1.2.3-rc1", "suffix"),
    ("v1.2.3+build", "build metadata"),
    ("v1.2", "two numbers"),
    ("v1.2.3.4", "four numbers"),
    ("v1..3", "empty number"),
    ("v1.2.-3", "negative"),
    ("vx.y.z", "letters"),
):
    parse_rejects(f"tag {bad} ({why})", with_line(2, "tag: " + bad), "tag rule")

for bad, why in (
    ("owner", "no slash"),
    ("a/b/c", "two slashes"),
    ("/name", "empty owner"),
    ("owner/", "empty name"),
    ("ow ner/name", "space"),
    ("owner/na:me", "colon"),
    ("owner/na@me", "at sign"),
    ("owner/na+me", "plus"),
    ("owner/na%me", "percent"),
    ("ow\\ner/name", "backslash"),
    ("o" * 101 + "/name", "owner of 101"),
    ("owner/" + "n" * 101, "name of 101"),
):
    parse_rejects(f"repository {bad[:30]} ({why})",
                  with_line(1, "repository: " + bad), "repository rule")

# ---------------------------------------------------------------------------
# Writer refusals
# ---------------------------------------------------------------------------

build_rejects("a repository with no slash", "repository rule", repository="owner")
build_rejects("a repository with two slashes", "repository rule", repository="a/b/c")
build_rejects("a repository with a space", "repository rule", repository="a b/c")
build_rejects("a repository with a forbidden character", "repository rule",
              repository="owner/na:me")
build_rejects("a repository with a trailing LF", "repository rule",
              repository="owner/name\n")
build_rejects("a repository with a non-ASCII letter", "repository rule",
              repository="owner/n\u00e4me")
build_rejects("an empty repository", "empty value", repository="")
build_rejects("a tag with a leading zero", "tag rule", tag="v01.2.3")
build_rejects("a tag with an Arabic-Indic digit", "tag rule", tag="v1.2.\u0663")
build_rejects("a tag without v", "tag rule", tag="1.2.3")
build_rejects("a tag with a suffix", "tag rule", tag="v1.2.3-rc1")
build_rejects("a tag with a trailing LF", "tag rule", tag="v1.2.3\n")
build_rejects("an empty tag", "empty value", tag="")
build_rejects("an uppercase commit", "lowercase hex", commit=COMMIT.upper())
build_rejects("a short commit", "hex length", commit=COMMIT[:-1])
build_rejects("a long commit", "hex length", commit=COMMIT + "0")
build_rejects("a commit with a trailing LF", "hex length", commit=COMMIT + "\n")
build_rejects("an empty commit", "empty value", commit="")
build_rejects("an uppercase sha256sums hash", "lowercase hex",
              sha256sums_sha256=SUMS.upper())
build_rejects("a short sha256sums hash", "hex length", sha256sums_sha256=SUMS[:-1])
build_rejects("a long sha256sums hash", "hex length", sha256sums_sha256=SUMS + "0")
build_rejects("an uppercase tarball hash", "lowercase hex",
              tarball_sha256=TARBALL.upper())
build_rejects("a short tarball hash", "hex length", tarball_sha256=TARBALL[:-1])
build_rejects("a long tarball hash", "hex length", tarball_sha256=TARBALL + "0")
build_rejects("a non-string tag", "type rule", tag=123)
build_rejects("bytes for a commit", "type rule", commit=COMMIT.encode())
build_rejects("None for a repository", "type rule", repository=None)

try:
    pq.tarball_name("v01.2.3")
    check("tarball_name rejects an invalid tag", False)
except pq.StatementError:
    check("tarball_name rejects an invalid tag", True)

try:
    pq.parse_statement("not bytes")  # type: ignore[arg-type]
    check("parse rejects a str", False)
except pq.StatementError:
    check("parse rejects a str", True)

# "Not bytes" above is malformed anyway, so it cannot tell a type check from
# the line rules. A str holding a valid statement can.
try:
    pq.parse_statement(EXPECTED.decode("ascii"))  # type: ignore[arg-type]
    check("parse rejects a str holding a valid statement [type rule]", False)
except pq.StatementError as e:
    check("parse rejects a str holding a valid statement [type rule]",
          "type rule" in str(e))
for view in (memoryview(EXPECTED),):
    try:
        pq.parse_statement(view)  # type: ignore[arg-type]
        check("parse rejects a memoryview [type rule]", False)
    except pq.StatementError as e:
        check("parse rejects a memoryview [type rule]", "type rule" in str(e))

# ---------------------------------------------------------------------------
# Rules the checks above did not pin down, each shown by a negative control
# ---------------------------------------------------------------------------

# The writer must not repair surrounding white space at either end.
build_rejects("a tag with a leading space", "tag rule", tag=" v1.2.3")
build_rejects("a repository with a leading space", "repository rule",
              repository=" owner/name")
build_rejects("a commit with a leading space", "hex length", commit=" " + COMMIT)
build_rejects("a sha256sums hash with a leading LF", "hex length",
              sha256sums_sha256="\n" + SUMS)
build_rejects("a tarball hash with a leading tab", "hex length",
              tarball_sha256="\t" + TARBALL)

# A lone non-ASCII digit is refused by [1-9] whatever the digit class is; one
# after an ASCII digit is what tells [0-9] from \d.
build_rejects("a tag with an Arabic-Indic digit after an ASCII one", "tag rule",
              tag="v1.2.1\u0663")
build_rejects("a tag with a fullwidth digit after an ASCII one", "tag rule",
              tag="v1.1\uff10.0")

# The repository character set is exactly [A-Za-z0-9._-].
for ch in "~!#$&'()*,;<=>?[]^`{|}\"":
    parse_rejects(f"repository with {ch!r}",
                  with_line(1, "repository: own" + ch + "er/name"), "repository rule")

# Every control byte, not only NUL, CR and tab, is refused by the byte rule.
for byte in (0x01, 0x08, 0x0B, 0x0C, 0x1B, 0x1F):
    parse_rejects(f"control byte 0x{byte:02x}",
                  EXPECTED.replace(b"v1.2.3", b"v1.2" + bytes([byte]) + b"3"), "ASCII")

# The writer runs its own reader on what it emits. Make the writer emit the
# fields out of order (the reader keeps its own order) and the reader must stop it.
_saved_names = pq.FIELD_NAMES
pq.FIELD_NAMES = ("repository", "commit", "tag", "sha256sums-sha256", "tarball-sha256")
try:
    build_rejects("the writer runs its own reader on what it emits", "field order")
finally:
    pq.FIELD_NAMES = _saved_names


# A str subclass could validate as one value and format as another.
class _Shifty(str):
    def __format__(self, spec: str) -> str:
        return "v9.9.9"

    def __str__(self) -> str:
        return "v9.9.9"


build_rejects("a str subclass for a tag", "type rule", tag=_Shifty(TAG))
build_rejects("a str subclass for a repository", "type rule",
              repository=type("_Sub", (str,), {})(REPO))

# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    manifest = d / "SHA256SUMS"
    tarball = d / f"keymaker-{TAG}.tar.gz"
    manifest.write_bytes(b"deadbeef  keymaker-v1.2.3.tar.gz\n")
    tarball.write_bytes(bytes(range(256)) * 17)
    m_hash = hashlib.sha256(manifest.read_bytes()).hexdigest()
    t_hash = hashlib.sha256(tarball.read_bytes()).hexdigest()

    r = run(["build", "--repository", REPO, "--tag", TAG, "--commit", COMMIT,
             "--manifest", str(manifest), "--tarball", str(tarball)])
    check("cli build exits 0", r.returncode == 0)
    check("cli build stdout is exactly the statement bytes",
          r.stdout == pq.build_statement(REPO, TAG, COMMIT, m_hash, t_hash))
    check("cli build stdout ends in one LF and no more",
          r.stdout.endswith(b"\n") and not r.stdout.endswith(b"\n\n"))
    check("cli build writes nothing to stderr", r.stderr == b"")
    stmt = d / "statement.txt"
    stmt.write_bytes(r.stdout)

    def build_args(**over: str) -> list:
        a = {"--repository": REPO, "--tag": TAG, "--commit": COMMIT,
             "--manifest": str(manifest), "--tarball": str(tarball)}
        a.update(over)
        return ["build"] + [x for kv in a.items() for x in kv]

    r = run(build_args(**{"--tag": "v01.2.3"}))
    check("cli build exits 2 on a leading-zero tag", r.returncode == 2 and r.stdout == b"")
    check("cli build names the rule on stderr", b"tag rule" in r.stderr)
    r = run(build_args(**{"--commit": COMMIT.upper()}))
    check("cli build exits 2 on an uppercase commit", r.returncode == 2 and r.stdout == b"")
    r = run(build_args(**{"--repository": "owner"}))
    check("cli build exits 2 on a bad repository", r.returncode == 2 and r.stdout == b"")
    r = run(build_args(**{"--manifest": str(d / "missing")}))
    check("cli build exits 2 on an unreadable manifest",
          r.returncode == 2 and r.stdout == b"" and r.stderr != b"")
    r = run(build_args(**{"--tarball": str(d / "missing")}))
    check("cli build exits 2 on an unreadable tarball",
          r.returncode == 2 and r.stdout == b"")
    r = run(build_args(**{"--manifest": str(d)}))
    check("cli build exits 2 when the manifest is a directory",
          r.returncode == 2 and r.stdout == b"")
    r = run(["build", "--repository", REPO])
    check("cli build exits 2 on missing arguments", r.returncode == 2)

    # check
    r = run(["check", str(stmt)])
    check("cli check exits 0 on a good statement", r.returncode == 0)
    check("cli check prints the five fields as name: value",
          r.stdout.decode().split("\n") == [
              f"repository: {REPO}", f"tag: {TAG}", f"commit: {COMMIT}",
              f"sha256sums-sha256: {m_hash}", f"tarball-sha256: {t_hash}", ""])
    r = run(["check", str(stmt), "--tag", TAG, "--repository", REPO,
             "--manifest", str(manifest), "--tarball", str(tarball)])
    check("cli check exits 0 when every comparison matches", r.returncode == 0)
    r = run(["check", str(stmt), "--tag", "v1.2.4"])
    check("cli check exits 1 on a mismatched tag", r.returncode == 1)
    check("cli check names the mismatched field", b"mismatch: tag:" in r.stderr)
    r = run(["check", str(stmt), "--repository", "other/name"])
    check("cli check exits 1 on a mismatched repository", r.returncode == 1)
    r = run(["check", str(stmt), "--repository", REPO.lower()])
    check("cli check compares the repository case-sensitively", r.returncode == 1)
    other_manifest = d / "other-SHA256SUMS"
    other_manifest.write_bytes(b"something else\n")
    r = run(["check", str(stmt), "--manifest", str(other_manifest)])
    check("cli check exits 1 on a mismatched manifest hash", r.returncode == 1)
    other_tarball = d / "other.tar.gz"
    other_tarball.write_bytes(b"not the tarball")
    r = run(["check", str(stmt), "--tarball", str(other_tarball)])
    check("cli check exits 1 on a mismatched tarball hash", r.returncode == 1)
    r = run(["check", str(stmt), "--tag", TAG, "--tarball", str(other_tarball)])
    check("cli check exits 1 if any one comparison fails", r.returncode == 1)
    r = run(["check", str(stmt), "--tag", "v1.2.4", "--tarball", str(other_tarball)])
    check("cli check reports every mismatch",
          r.returncode == 1 and b"mismatch: tag:" in r.stderr
          and b"mismatch: tarball-sha256:" in r.stderr)
    r = run(["check", str(stmt), "--tag", "v01.2.3"])
    check("cli check treats an invalid --tag as a mismatch (1)", r.returncode == 1)
    r = run(["check", str(stmt), "--manifest", str(d / "missing")])
    check("cli check exits 2 on an unreadable manifest", r.returncode == 2)
    r = run(["check", str(stmt), "--tarball", str(d / "missing")])
    check("cli check exits 2 on an unreadable tarball", r.returncode == 2)
    r = run(["check", str(d / "missing-statement")])
    check("cli check exits 2 on an unreadable statement", r.returncode == 2)

    bad = d / "bad.txt"
    bad.write_bytes(r"".encode() + stmt.read_bytes()[:-1])
    r = run(["check", str(bad)])
    check("cli check exits 2 on a statement missing its final LF",
          r.returncode == 2 and b"final LF" in r.stderr and r.stdout == b"")
    bad.write_bytes(stmt.read_bytes() + b"\n")
    r = run(["check", str(bad)])
    check("cli check exits 2 on an extra trailing LF", r.returncode == 2)
    bad.write_bytes(stmt.read_bytes().replace(b"\n", b"\r\n"))
    r = run(["check", str(bad)])
    check("cli check exits 2 on CR LF", r.returncode == 2)
    bad.write_bytes(stmt.read_bytes().replace(m_hash.encode(), m_hash.upper().encode()))
    r = run(["check", str(bad), "--tag", TAG])
    check("cli check exits 2 on uppercase hex, even when comparisons match",
          r.returncode == 2)
    r = run(["check", str(bad), "--tag", "v9.9.9"])
    check("cli check exits 2, not 1, when the statement is malformed and a "
          "comparison would fail", r.returncode == 2)

    # check says on every run, on stderr, that no signature was verified.
    warning = pq.NO_SIGNATURE_WARNING.encode("ascii")
    check("the run-time warning says no signature was verified",
          b"no signature verified" in warning)
    r = run(["check", str(stmt), "--tag", TAG])
    check("cli check warns on stderr when every comparison matches",
          r.returncode == 0 and warning in r.stderr and warning not in r.stdout)
    r = run(["check", str(stmt)])
    check("cli check warns on stderr with no comparisons, and still exits 0",
          r.returncode == 0 and warning in r.stderr)
    r = run(["check", str(stmt), "--tag", "v1.2.4"])
    check("cli check warns on stderr when a comparison fails",
          r.returncode == 1 and warning in r.stderr)
    check("cli check gives the warning before any mismatch line",
          r.stderr.find(warning) < r.stderr.find(b"mismatch:"))
    # Files are hashed before any field is printed.
    r = run(["check", str(stmt), "--tag", TAG, "--manifest", str(d / "missing")])
    check("cli check prints no field when a file to hash is unreadable",
          r.returncode == 2 and r.stdout == b"")
    r = run(["check", str(stmt), "--tarball", str(d)])
    check("cli check prints no field when the tarball is a directory",
          r.returncode == 2 and r.stdout == b"")

    # Each flag at most once, in both commands.
    r = run(build_args() + ["--tag", "v9.9.9"])
    check("cli build exits 2 on a flag given twice, with nothing on stdout",
          r.returncode == 2 and r.stdout == b"" and b"more than once" in r.stderr)
    r = run(build_args() + ["--manifest", str(manifest)])
    check("cli build exits 2 on a flag given twice with the same value",
          r.returncode == 2 and r.stdout == b"")
    r = run(["check", str(stmt), "--tag", "v9.9.9", "--tag", TAG])
    check("cli check exits 2 on a flag given twice, not the last one winning",
          r.returncode == 2 and r.stdout == b"" and b"more than once" in r.stderr)

    # No abbreviations: a flag is matched whole or not at all.
    for short, full in (("--rep", "--repository"), ("--tar", "--tarball"),
                        ("--man", "--manifest"), ("--c", "--commit")):
        a = build_args()
        a[a.index(full)] = short
        r = run(a)
        check(f"cli build refuses the abbreviation {short} (exit 2)",
              r.returncode == 2 and r.stdout == b"" and b"unknown argument" in r.stderr)
    r = run(["check", str(stmt), "--tar", str(tarball)])
    check("cli check refuses the abbreviation --tar (exit 2)",
          r.returncode == 2 and r.stdout == b"")

    # --flag=value is refused, as the JS CLI refuses it.
    a = build_args()
    i = a.index("--tag")
    r = run(a[:i] + ["--tag=" + TAG] + a[i + 2:])
    check("cli build refuses --tag=VALUE (exit 2)",
          r.returncode == 2 and r.stdout == b"" and b"unknown argument" in r.stderr)
    a = build_args()
    i = a.index("--repository")
    r = run(a[:i] + ["--repository=" + REPO] + a[i + 2:])
    check("cli build refuses --repository=VALUE (exit 2)",
          r.returncode == 2 and r.stdout == b"")
    r = run(["check", str(stmt), "--tag=" + TAG])
    check("cli check refuses --tag=VALUE (exit 2)",
          r.returncode == 2 and r.stdout == b"")

    # A value is the next argument whatever it looks like: 11.1 allows a
    # repository that begins with a hyphen.
    for repo in ("-owner/name", "owner/-name", "-/-", "--/--", "-x/y"):
        r = run(build_args(**{"--repository": repo}))
        check(f"cli build accepts the repository {repo} as --repository {repo}",
              r.returncode == 0
              and r.stdout == pq.build_statement(repo, TAG, COMMIT, m_hash, t_hash))
    hstmt = d / "hyphen-statement.txt"
    hstmt.write_bytes(pq.build_statement("-owner/name", TAG, COMMIT, m_hash, t_hash))
    r = run(["check", str(hstmt), "--repository", "-owner/name"])
    check("cli check compares a repository that begins with a hyphen",
          r.returncode == 0)
    r = run(build_args(**{"--repository": "--tag"}))
    check("cli build takes a flag name in a value position as the value",
          r.returncode == 2 and r.stdout == b"" and b"repository rule" in r.stderr)
    r = run(build_args(**{"--repository": "-h"}))
    check("cli build takes -h in a value position as the value, not as help",
          r.returncode == 2 and r.stdout == b"" and b"repository rule" in r.stderr)

    # Other usage errors.
    r = run(build_args()[:-1])
    check("cli build exits 2 on a flag with no value", r.returncode == 2 and r.stdout == b"")
    r = run(build_args() + ["extra"])
    check("cli build exits 2 on a stray argument", r.returncode == 2 and r.stdout == b"")
    r = run([])
    check("cli exits 2 with no command", r.returncode == 2 and r.stdout == b"")
    r = run(["sign"])
    check("cli exits 2 on an unknown command", r.returncode == 2 and r.stdout == b"")
    r = run(["check"])
    check("cli check exits 2 with no statement", r.returncode == 2)
    r = run(["check", "--tag", TAG, str(stmt)])
    check("cli check exits 2 when a flag comes before the statement",
          r.returncode == 2 and r.stdout == b"")

    # A statement that cannot be written is exit 2, never a traceback.
    if os.name == "posix":
        r = subprocess.run(CLI + build_args(), capture_output=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           preexec_fn=lambda: os.close(1))
        check("cli build exits 2 when stdout is closed",
              r.returncode == 2 and b"Traceback" not in r.stderr)
        if os.path.exists("/dev/full"):
            # Buffered and unbuffered stdout fail at different moments: a
            # buffered one is flushed again at exit, which would turn exit 2
            # into 120. -I ignores PYTHONUNBUFFERED in the environment, so
            # the first run is buffered whatever the caller has set.
            for flag, mode in (("-I", "buffered"), ("-u", "unbuffered")):
                with open("/dev/full", "wb") as full:
                    r = subprocess.run([sys.executable, flag] + CLI[1:] + build_args(),
                                       stdout=full, stderr=subprocess.PIPE)
                check(f"cli build exits 2 when {mode} stdout is full",
                      r.returncode == 2 and b"cannot write" in r.stderr)

    for args in (["--help"], ["-h"], ["build", "--help"], ["check", "--help"],
                 ["check", "-h"], build_args() + ["--help"]):
        r = run(args)
        check(f"cli {' '.join(args[:2])}... help exits 0 with the no-signature text",
              r.returncode == 0 and b"verifies NO signature" in r.stdout
              and b"proves nothing" in r.stdout)

    h = run(["--help"])
    ch = run(["check", "--help"])
    text = (h.stdout + ch.stdout).decode().lower()
    check("--help says no signature is verified",
          "no signature" in text and "proves nothing" in text)
    check("module docstring says no signature is verified",
          "verifies no signature" in (pq.__doc__ or "").lower()
          and "proves nothing" in (pq.__doc__ or "").lower())

# ---------------------------------------------------------------------------

failed = [name for name, ok in results if not ok]
print()
print(f"{len(results) - len(failed)}/{len(results)} checks passed"
      + ("" if not failed else f", {len(failed)} FAILED"))
sys.exit(1 if failed else 0)
