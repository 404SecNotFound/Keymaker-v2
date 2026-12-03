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

Flags are read exactly as scripts/pq-statement.mjs reads them: each flag is
followed by its value as the next argument, and that argument is the value
whatever it looks like, so a repository such as `-owner/name` (valid under
11.1) works. The `--flag=value` form, abbreviations and a flag given twice are
usage errors. For `check`, STATEMENT comes first.

THIS TOOL VERIFIES NO SIGNATURE. `check` reads a statement and compares its
fields with what it is given. A statement that nobody has verified a signature
over proves nothing: anyone can write a file that parses. Verify the signature
first (docs/PQ-RELEASE-SIGNATURE.md section 11.4), then use this to read what
the signature covers. `check` says so on stderr every time it runs.

Exit status: 0 success, 1 a given comparison failed (check only), 2 malformed
statement, invalid input, a usage error, or a file that cannot be read or
written.
"""

from __future__ import annotations

import hashlib
import re
import sys
from types import SimpleNamespace
from typing import Dict, List, Optional, Tuple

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
    # Exactly str: a subclass could validate as one value and format as
    # another, and the writer would then emit bytes it never checked.
    if type(value) is not str:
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


NO_SIGNATURE_WARNING = (
    "warning: no signature verified; these fields are only what the file says"
)


def _cmd_build(args: SimpleNamespace) -> int:
    statement = build_statement(
        args.repository,
        args.tag,
        args.commit,
        _sha256_file(args.manifest),
        _sha256_file(args.tarball),
    )
    try:
        sys.stdout.buffer.write(statement)
        sys.stdout.buffer.flush()
    except (OSError, AttributeError) as e:
        # AttributeError: stdout is closed (sys.stdout is None). Dropping
        # sys.stdout stops the interpreter retrying the flush at exit, which
        # would turn exit status 2 into 120.
        sys.stdout = None  # type: ignore[assignment]
        raise StatementError(
            f"cannot write the statement to stdout: {e}"
        ) from None
    return 0


def _cmd_check(args: SimpleNamespace) -> int:
    try:
        with open(args.statement, "rb") as f:
            data = f.read()
    except OSError as e:
        raise StatementError(
            f"cannot read {args.statement}: {e.strerror or e}"
        ) from None
    fields = parse_statement(data)
    # Said on every run, before anything else, where a person reading the
    # terminal sees it: nothing here checked a signature.
    print(NO_SIGNATURE_WARNING, file=sys.stderr)

    # Every file is hashed before any field is printed, so a run that fails
    # on an unreadable file leaves nothing on stdout.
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

    for name, key in FIELDS:
        print(f"{name}: {fields[key]}")
    status = 0
    for name, key, given in wanted:
        if fields[key] != given:
            print(
                f"mismatch: {name}: statement has {fields[key]}, given {given}",
                file=sys.stderr,
            )
            status = 1
    return status


# The flags of each command, read the way scripts/pq-statement.mjs reads them:
# `--flag VALUE`, the value taken verbatim from the next argument.
_FLAGS = {
    "build": ("--repository", "--tag", "--commit", "--manifest", "--tarball"),
    "check": ("--tag", "--repository", "--manifest", "--tarball"),
}
_HELP_FLAGS = ("-h", "--help")

_NO_SIGNATURE_HELP = (
    "This tool verifies NO signature: it reads a statement, and a statement\n"
    "nobody has verified a signature over proves nothing.\n"
)
_FLAG_RULES = (
    "Each flag is followed by its value as the next argument, taken verbatim,\n"
    "so a value may begin with a hyphen. The --flag=VALUE form and abbreviated\n"
    "flags are refused, and each flag may be given at most once.\n"
)
_EXIT_STATUS = (
    "Exit status: 0 success, 1 a given comparison failed (check only), 2 a\n"
    "malformed statement, invalid input, a usage error, or a file that cannot\n"
    "be read or written.\n"
)
_USAGE = {
    None: "usage: pq_statement.py {build,check} ...\n",
    "build": (
        "usage: pq_statement.py build --repository OWNER/NAME --tag TAG\n"
        "                             --commit COMMIT --manifest PATH --tarball PATH\n"
    ),
    "check": (
        "usage: pq_statement.py check STATEMENT_PATH [--tag TAG]\n"
        "                             [--repository OWNER/NAME] [--manifest PATH]\n"
        "                             [--tarball PATH]\n"
    ),
}
_HELP = {
    None: (
        _USAGE[None] + "\n"
        "Build and read the release statement of docs/PQ-RELEASE-SIGNATURE.md\n"
        "section 11.1.\n\n" + _NO_SIGNATURE_HELP + "\n"
        "commands:\n"
        "  build   hash the manifest and the tarball and write the statement\n"
        "          bytes to stdout\n"
        "  check   parse a statement strictly, print its five fields, and\n"
        "          compare any field given on the command line\n\n"
        + _FLAG_RULES + "\n" + _EXIT_STATUS
    ),
    "build": (
        _USAGE["build"] + "\n"
        "Hash the manifest and the tarball and write the statement to stdout.\n\n"
        + _NO_SIGNATURE_HELP + "\n"
        "  --repository OWNER/NAME  the repository\n"
        "  --tag TAG                the release tag, vMAJOR.MINOR.PATCH\n"
        "  --commit COMMIT          40 lowercase hex digits\n"
        "  --manifest PATH          the release's SHA256SUMS file\n"
        "  --tarball PATH           keymaker-<tag>.tar.gz\n\n"
        + _FLAG_RULES + "\n" + _EXIT_STATUS
    ),
    "check": (
        _USAGE["check"] + "\n"
        "Parse a statement strictly, print its five fields, and compare any\n"
        "field given on the command line. It says on stderr, every time it\n"
        "runs, that no signature was verified.\n\n"
        + _NO_SIGNATURE_HELP + "\n"
        "  STATEMENT_PATH           the statement; it comes before any flag\n"
        "  --tag TAG                expected tag\n"
        "  --repository OWNER/NAME  expected repository, compared byte for byte\n"
        "  --manifest PATH          SHA256SUMS file to hash and compare\n"
        "  --tarball PATH           tarball to hash and compare\n\n"
        + _FLAG_RULES + "\n" + _EXIT_STATUS
    ),
}


class _UsageError(Exception):
    def __init__(self, command: Optional[str], message: str) -> None:
        super().__init__(message)
        self.command = command
        self.message = message


def _parse_argv(argv: List[str]) -> Tuple[Optional[str], Optional[SimpleNamespace]]:
    """(command, arguments), or (command, None) when help was asked for."""
    if not argv:
        raise _UsageError(None, "a command is required: build or check")
    command = argv[0]
    if command in _HELP_FLAGS:
        return None, None
    if command not in _FLAGS:
        raise _UsageError(None, f"unknown command {command!r}")
    allowed = _FLAGS[command]
    rest = argv[1:]
    statement = None
    if command == "check":
        if not rest:
            raise _UsageError(command, "STATEMENT_PATH is required")
        if rest[0] in _HELP_FLAGS:
            return command, None
        if rest[0] in allowed:
            raise _UsageError(command, "STATEMENT_PATH comes first, before any flag")
        statement, rest = rest[0], rest[1:]
    values: Dict[str, Optional[str]] = {flag: None for flag in allowed}
    i = 0
    while i < len(rest):
        flag = rest[i]
        if flag in _HELP_FLAGS:
            return command, None
        if flag not in values:
            raise _UsageError(command, f"unknown argument {flag!r}")
        if values[flag] is not None:
            raise _UsageError(command, f"{flag} given more than once")
        if i + 1 >= len(rest):
            raise _UsageError(command, f"{flag} needs a value")
        values[flag] = rest[i + 1]
        i += 2
    if command == "build":
        for flag in allowed:
            if values[flag] is None:
                raise _UsageError(command, f"{flag} is required")
    args = SimpleNamespace(
        statement=statement, **{flag[2:]: value for flag, value in values.items()}
    )
    return command, args


def main(argv: Optional[List[str]] = None) -> int:
    try:
        command, args = _parse_argv(list(sys.argv[1:] if argv is None else argv))
    except _UsageError as e:
        prog = "pq_statement.py" + (f" {e.command}" if e.command else "")
        sys.stderr.write(_USAGE[e.command])
        print(f"{prog}: error: {e.message}", file=sys.stderr)
        return 2
    if args is None:
        print(_HELP[command], end="")
        return 0
    try:
        return (_cmd_build if command == "build" else _cmd_check)(args)
    except StatementError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
