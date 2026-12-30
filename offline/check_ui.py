"""Run the file-only UI checks and independently open each synthetic download."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))
import keym2

ENGINES = ("chromium", "firefox", "webkit")
WITH_EXTRA = (*ENGINES, "firefox-extra")
# Minimum number of cases per browser. New cases run automatically.
MINIMUM = {
    "seed-entry.spec.ts": 8, "seedqr-import.spec.ts": 13,
    "session-privacy.spec.ts": 42, "device-rehearsal.spec.ts": 8,
    "emergency-checklist.spec.ts": 3,
}
# Fixed synthetic samples only. Picker and Standard use 16 bytes of 0x7f.
SAMPLE = b"legal winner thank year wave sausage worth useful legal winner thank yellow"
# The 32-byte binary test symbol in tests/browser/compact-symbols.ts.
COMPACT = (b"abstract ivory industry jar praise service talk skirt during october lounge achieve "
           b"worth grocery verify infant maximum segment stereo media drama math amazing betray")
SAMPLES = {"picker": SAMPLE, "qr": SAMPLE, "compact": COMPACT}
PASSWORD = "correct-horse-battery-staple-9271!X"


def digest(data):
    return sha256(data).hexdigest()


def specs(suite):
    yield from suite["specs"]
    for child in suite.get("suites", []):
        yield from specs(child)


def coverage(report, projects=ENGINES):
    counts = {}
    if report["errors"]:
        raise ValueError("Playwright reported errors")
    for suite in report["suites"]:
        name = suite["file"]
        # Playwright may split a case across projects or group its tests.
        # Include the title since parameterized cases can share a line.
        cases = {}
        for case in specs(suite):
            key = (case["line"], case["title"])
            browsers = cases.setdefault(key, [])
            for test in case["tests"]:
                browsers.append(test["projectName"])
                if (test["expectedStatus"] != "passed" or test["status"] != "expected"
                        or [r["status"] for r in test["results"]] != ["passed"]):
                    raise ValueError(f"Required a first-attempt pass for {name} in {test['projectName']}")
        if name in counts or name not in MINIMUM or len(cases) < MINIMUM[name]:
            raise ValueError(f"Unexpected coverage for {name}")
        if any(sorted(browsers) != sorted(projects) for browsers in cases.values()):
            raise ValueError(f"Incomplete browser coverage for {name}")
        counts[name] = len(cases) * len(projects)
    if counts.keys() != MINIMUM.keys():
        raise ValueError("Missing offline UI suite")
    return counts


def require_rejection(data, password):
    try:
        keym2.decrypt(data, password)
    except keym2.KeymError:
        return
    raise ValueError("Reference reader accepted an incorrect password or altered backup")


def recover(folder, app, projects=ENGINES):
    pending = set(product(projects, SAMPLES))
    results = []
    versions = {}
    seen = set()
    for path in sorted(folder.glob("*/recovery.json")):
        case = json.loads(path.read_text())
        project, method = case["project"], case["method"]
        if case["engine"] != ("firefox" if project == "firefox-extra" else project):
            raise ValueError(f"Wrong browser for {project}")
        if ((project, method) not in pending or case["offline"] is not True
                or case.get("standaloneCopy") is not True or case["app"] != app):
            raise ValueError(f"Unexpected or repeated recovery for {project}/{method}")
        pending.remove((project, method))
        if not case["version"] or versions.setdefault(project, case["version"]) != case["version"]:
            raise ValueError(f"Browser version changed for {project}")
        saved = path.with_name("synthetic.keym").read_bytes()
        restored = path.with_name("synthetic.txt").read_bytes()
        saved_hash = digest(saved)
        if saved_hash in seen or not (
            saved_hash == case["saved"] == case["selectedForVerify"] == case["selectedForRestore"]
        ):
            raise ValueError(f"Reused or mismatched backup for {project}/{method}")
        seen.add(saved_hash)
        if case["verifyDownloads"] != 0:
            raise ValueError(f"Verify-only downloaded a file in {project}/{method}")
        opened = keym2.decrypt(saved, PASSWORD)
        expected = SAMPLES[method]
        if not (restored == opened == expected and case["bytes"] == len(expected)
                and case["original"] == case["restored"] == digest(expected)):
            raise ValueError(f"Plaintext mismatch for {project}/{method}")
        require_rejection(saved, "synthetic-incorrect-credential")
        require_rejection(saved[:-1] + bytes([saved[-1] ^ 1]), PASSWORD)
        results.append(dict(case, python=digest(opened), wrongPasswordRejected=True, changedBackupRejected=True))
    if pending:
        raise ValueError(f"Missing recovery checks: {sorted(pending)}")
    if versions.get("firefox-extra") == versions["firefox"]:
        raise ValueError("Duplicate Firefox version")
    return results


def candidate(revision):
    subprocess.run(["node", "offline/release.mjs", "check", "offline/dist", revision], cwd=ROOT, check=True)
    return digest((ROOT / "offline/dist/keymaker.html").read_bytes())


def check_copy(path, app):
    # Compare with the checked source, never a manifest on the transfer medium.
    if (list(path.parent.iterdir()) != [path] or path.is_symlink() or not path.is_file()
            or path.stat().st_nlink != 1 or digest(path.read_bytes()) != app):
        raise ValueError("Unexpected standalone copy")


def transfer(source, folder, app):
    # A single HTML file, with a path that needs URL escaping in all engines.
    path = folder / "USB copy · 100% #" / "keymaker.html"
    path.parent.mkdir()
    with path.open("xb") as output:
        output.write(source.read_bytes())
    check_copy(path, app)
    return path


def main():
    evidence = ROOT / "offline/evidence"
    evidence.mkdir(exist_ok=True)
    summary = evidence / "offline-ui.json"
    summary.write_text('{"status":"incomplete"}\n')
    if len(sys.argv) != 1 or not os.environ.get("KEYMAKER_BUILD_ID"):
        raise SystemExit("Set KEYMAKER_BUILD_ID and run npm run test:offline-ui without arguments")
    revision = os.environ["KEYMAKER_BUILD_ID"]
    projects = WITH_EXTRA if "KEYMAKER_EXTRA_FIREFOX" in os.environ else ENGINES
    app = candidate(revision)
    # Never accept prior downloads or parse the human-readable console log.
    with TemporaryDirectory(dir=evidence) as temp:
        copy = transfer(ROOT / "offline/dist/keymaker.html", Path(temp), app)
        report = Path(temp) / "playwright.json"
        output = Path(temp) / "downloads"
        subprocess.run([
            "node", "node_modules/@playwright/test/cli.js", "test",
            "--config", "offline/playwright.config.ts", "--output", str(output),
        ], cwd=ROOT, check=True, env=dict(os.environ, KEYMAKER_SEEDQR_OFFLINE="1",
                                       KEYMAKER_UI_COPY=str(copy), KEYMAKER_UI_SHA256=app,
                                       PLAYWRIGHT_JSON_OUTPUT_FILE=str(report)))
        check_copy(copy, app)
        passed = coverage(json.loads(report.read_text()), projects)
        results = recover(output, app, projects)
    if candidate(revision) != app:
        raise ValueError("Offline HTML changed during testing")
    summary.write_text(json.dumps(dict(status="passed", revision=revision, app=app, standaloneCopy=True,
                                       passed=passed, recoveries=results), indent=2) + "\n")
    for case in results:
        print(case["project"], case["version"], case["method"], "restored", case["bytes"], "bytes", case["python"])
    print(sum(passed.values()), "offline UI checks and", len(results), "independent restores passed")


if __name__ == "__main__":
    main()
