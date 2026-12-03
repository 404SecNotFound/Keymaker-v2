#!/usr/bin/env python3
"""
Release statement of docs/PQ-RELEASE-SIGNATURE.md section 11.1, in Python.

Written from that section's prose alone. It is the reference reading of the
statement: a writer that emits exactly one encoding, and a reader that rejects
everything else.

A statement is exactly six lines, each ending in one LF:

    keymaker release statement v1
    repository: <owner>/<name>
    tag: <tag>
    commit: <40 lowercase hex digits>
    sha256sums-sha256: <64 lowercase hex digits>
    tarball-sha256: <64 lowercase hex digits>

Library:
    build_statement(repository, tag, commit, sha256sums_sha256, tarball_sha256)
    parse_statement(data) -> dict
    tarball_name(tag) -> "keymaker-<tag>.tar.gz"
    StatementError (a ValueError)

Command line:
    pq_statement.py build --repository R --tag T --commit C --manifest PATH --tarball PATH
    pq_statement.py check STATEMENT [--tag T] [--repository R] [--manifest PATH] [--tarball PATH]

THIS TOOL VERIFIES NO SIGNATURE. `check` reads a statement and compares its
fields with what it is given. A statement that nobody has verified a signature
over proves nothing: anyone can write a file that parses. Verify the signature
first (docs/PQ-RELEASE-SIGNATURE.md section 11.4), then use this to read what
the signature covers.

Exit status: 0 success, 1 a given comparison failed (check only), 2 malformed
statement, invalid input, or an unreadable file.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from typing import Dict, List, Optional

LABEL = "keymaker release statement v1"

# Field name as written in the statement, and the key parse_statement returns.
FIELDS = (
    ("repository", "repository"),
    ("tag", "tag"),
    ("commit", "commit"),
    ("sha256sums-sha256", "sha256sums_sha256"),
    ("tarball-sha256", "tarball_sha256"),
)
FIELD_NAMES = tuple(name for name, _ in FIELDS)

LINE_COUNT = 1 + len(FIELDS)

# [0-9], never \d, and re.ASCII besides: the prose says digits, and a Unicode
# digit is not one.
_REPO_PART = re.compile(r"[A-Za-z0-9._-]{1,100}", re.ASCII)
_TAG = re.compile(
    r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", re.ASCII
)
_LOWER_HEX = re.compile(r"[0-9a-f]+", re.ASCII)

_HEX_LENGTH = {"commit": 40, "sha256sums-sha256": 64, "tarball-sha256": 64}


class StatementError(ValueError):
    """A statement, or an input to one, breaks a rule of section 11.1."""


# ---------------------------------------------------------------------------
# Field validation (shared by the writer and the reader)
# ---------------------------------------------------------------------------

def _validate_repository(value: str) -> None:
    parts = value.split("/")
    if len(parts) != 2:
        raise StatementError(
            "repository rule: must be <owner>/<name> with exactly one slash"
        )
    for part in parts:
        if _REPO_PART.fullmatch(part) is None:
            raise StatementError(
                "repository rule: each part must match [A-Za-z0-9._-]{1,100}"
            )


def _validate_tag(value: str) -> None:
    if _TAG.fullmatch(value) is None:
        raise StatementError(
            "tag rule: must be v<major>.<minor>.<patch>, digits only, "
            "no leading zero except a lone 0"
        )


def _validate_hex(name: str, value: str) -> None:
    want = _HEX_LENGTH[name]
    if len(value) != want:
        raise StatementError(
            f"hex length rule: {name} must be {want} lowercase hex digits, "
            f"got {len(value)} characters"
        )
    if _LOWER_HEX.fullmatch(value) is None:
        raise StatementError(
            f"lowercase hex rule: {name} must be lowercase hex digits only"
        )


def _validate_field(name: str, value: object) -> None:
    if not isinstance(value, str):
        raise StatementError(f"type rule: {name} must be a string")
    if value == "":
        raise StatementError(f"empty value rule: {name} is empty")
    if name == "repository":
        _validate_repository(value)
    elif name == "tag":
        _validate_tag(value)
    else:
        _validate_hex(name, value)


def tarball_name(tag: str) -> str:
    """The release tarball's file name. Derived from the tag, never a field."""
    _validate_field("tag", tag)
    return f"keymaker-{tag}.tar.gz"


# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------

def build_statement(
    repository: str,
    tag: str,
    commit: str,
    sha256sums_sha256: str,
    tarball_sha256: str,
) -> bytes:
    """The one valid encoding of this release. Invalid input is never repaired."""
    values = {
        "repository": repository,
        "tag": tag,
        "commit": commit,
        "sha256sums-sha256": sha256sums_sha256,
        "tarball-sha256": tarball_sha256,
    }
    lines = [LABEL]
    for name in FIELD_NAMES:
        _validate_field(name, values[name])
        lines.append(f"{name}: {values[name]}")
    out = ("\n".join(lines) + "\n").encode("ascii")
    # The writer holds itself to the reader's rules.
    parse_statement(out)
    return out


# ---------------------------------------------------------------------------
# Reader
# ---------------------------------------------------------------------------

def _check_bytes(data: bytes) -> None:
    if data[:3] == b"\xef\xbb\xbf":
        raise StatementError("byte order mark rule: statement starts with a BOM")
    for offset, b in enumerate(data):
        if b == 0x0A or 0x20 <= b <= 0x7E:
            continue
        if b == 0x0D:
            raise StatementError(f"CR rule: CR byte at offset {offset}")
        if b == 0x09:
            raise StatementError(f"tab rule: tab byte at offset {offset}")
        if b >= 0x80:
            raise StatementError(
                f"ASCII rule: non-ASCII byte 0x{b:02x} at offset {offset}"
            )
        raise StatementError(
            f"ASCII rule: control byte 0x{b:02x} at offset {offset}"
        )


def parse_statement(data: bytes) -> Dict[str, str]:
    """Parse a statement, rejecting everything 11.1 says a reader MUST reject."""
    if not isinstance(data, (bytes, bytearray)):
        raise StatementError("type rule: a statement is bytes")
    data = bytes(data)

    _check_bytes(data)

    if not data.endswith(b"\n"):
        raise StatementError("final LF rule: statement must end with one LF")

    lines: List[str] = data[:-1].decode("ascii").split("\n")

    # An extra trailing LF shows up here as an empty last line.
    for number, line in enumerate(lines, start=1):
        if line == "":
            raise StatementError(f"blank line rule: line {number} is empty")

    if len(lines) != LINE_COUNT:
        raise StatementError(
            f"line count rule: exactly {LINE_COUNT} lines, got {len(lines)}"
        )

    if lines[0] != LABEL:
        raise StatementError(
            f"domain label rule: line 1 must be exactly {LABEL!r}"
        )

    result: Dict[str, str] = {}
    for index, (expected, key) in enumerate(FIELDS, start=1):
        line = lines[index]
        name, colon, rest = line.partition(":")
        if colon == "":
            raise StatementError(f"field syntax rule: line {index + 1} has no colon")
        if name != expected:
            if name in FIELD_NAMES:
                raise StatementError(
                    f"field order rule: line {index + 1} is {name!r}, "
                    f"expected {expected!r} (duplicated or reordered field)"
                )
            raise StatementError(
                f"field name rule: line {index + 1} is {name!r}, "
                f"expected {expected!r}"
            )
        if not rest.startswith(" "):
            raise StatementError(
                f"separator rule: {expected} needs one space after the colon"
            )
        value = rest[1:]
        if value.startswith(" "):
            raise StatementError(
                f"separator rule: {expected} has two spaces after the colon"
            )
        _validate_field(expected, value)
        result[key] = value
    return result


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError as e:
        raise StatementError(f"cannot read {path}: {e.strerror or e}") from None
    return h.hexdigest()


def _cmd_build(args: argparse.Namespace) -> int:
    statement = build_statement(
        args.repository,
        args.tag,
        args.commit,
        _sha256_file(args.manifest),
        _sha256_file(args.tarball),
    )
    sys.stdout.buffer.write(statement)
    sys.stdout.buffer.flush()
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        with open(args.statement, "rb") as f:
            data = f.read()
    except OSError as e:
        raise StatementError(
            f"cannot read {args.statement}: {e.strerror or e}"
        ) from None
    fields = parse_statement(data)
    for name, key in FIELDS:
        print(f"{name}: {fields[key]}")

    wanted: List[tuple] = []
    if args.repository is not None:
        wanted.append(("repository", "repository", args.repository))
    if args.tag is not None:
        wanted.append(("tag", "tag", args.tag))
    if args.manifest is not None:
        wanted.append(
            ("sha256sums-sha256", "sha256sums_sha256", _sha256_file(args.manifest))
        )
    if args.tarball is not None:
        wanted.append(
            ("tarball-sha256", "tarball_sha256", _sha256_file(args.tarball))
        )
    status = 0
    for name, key, given in wanted:
        if fields[key] != given:
            print(
                f"mismatch: {name}: statement has {fields[key]}, given {given}",
                file=sys.stderr,
            )
            status = 1
    return status


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pq_statement.py",
        description=(
            "Build and read the release statement of "
            "docs/PQ-RELEASE-SIGNATURE.md section 11.1. "
            "This tool verifies NO signature: it reads a statement, and a "
            "statement nobody has verified a signature over proves nothing."
        ),
    )
    sub = p.add_subparsers(dest="command", required=True)

    b = sub.add_parser(
        "build",
        help="write the statement bytes to stdout",
        description="Hash the manifest and the tarball and write the statement.",
    )
    b.add_argument("--repository", required=True, metavar="OWNER/NAME")
    b.add_argument("--tag", required=True)
    b.add_argument("--commit", required=True, help="40 lowercase hex digits")
    b.add_argument("--manifest", required=True, metavar="PATH",
                   help="the release's SHA256SUMS file")
    b.add_argument("--tarball", required=True, metavar="PATH",
                   help="keymaker-<tag>.tar.gz")
    b.set_defaults(func=_cmd_build)

    c = sub.add_parser(
        "check",
        help="parse a statement strictly and compare fields",
        description=(
            "Parse a statement strictly, print its five fields, and compare "
            "any field given on the command line. Verifies NO signature: a "
            "statement nobody has verified a signature over proves nothing."
        ),
    )
    c.add_argument("statement", metavar="STATEMENT_PATH")
    c.add_argument("--tag")
    c.add_argument("--repository", metavar="OWNER/NAME")
    c.add_argument("--manifest", metavar="PATH",
                   help="SHA256SUMS file to hash and compare")
    c.add_argument("--tarball", metavar="PATH",
                   help="tarball to hash and compare")
    c.set_defaults(func=_cmd_check)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.func(args)
    except StatementError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
