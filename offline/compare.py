"""Open the saved synthetic files with the independent reference reader."""
import sys
import os
from pathlib import Path
from hashlib import sha256
import json

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "reference"))
import keym2

data = root / "offline" / "evidence"
app = sha256((root / "offline" / "dist" / "keymaker.html").read_bytes()).hexdigest()
summary = data / "independent.json"
summary.write_text('{"status":"incomplete"}\n')
results = []
seen = set()
PASSWORD = "Museum-demo-Willow-38-North!"


def require_rejection(content, password):
    try:
        keym2.decrypt(content, password)
    except keym2.KeymError:
        return
    raise AssertionError("Reference reader accepted incorrect password or altered file")


def compare(case, original, encrypted, restored, observed):
    before = original.read_bytes()
    saved = encrypted.read_bytes()
    after = restored.read_bytes()
    opened = keym2.decrypt(saved, PASSWORD)
    if not (before == after == opened):
        raise ValueError("Recovery mismatch")
    digest = sha256(saved).hexdigest()
    if digest != observed:
        raise ValueError("The selected encrypted file changed")
    results.append(dict(case=case, bytes=len(before), encrypted=digest,
                        original=sha256(before).hexdigest(), browser=sha256(after).hexdigest(),
                        python=sha256(opened).hexdigest()))
    print(case, len(before), results[-1]["python"])
    return saved


controls = json.loads((data / "controls" / "results.json").read_text())
engines = ["chromium", "firefox", "webkit"]
if "KEYMAKER_EXTRA_FIREFOX" in os.environ:
    engines.append("firefox-extra")
if controls["build"]["hash"] != app or [c["name"] for c in controls["cases"]] != engines:
    raise ValueError("Controls do not cover this build and browser list")
versions = {c["name"]: c["version"] for c in controls["cases"]}
if versions.get("firefox-extra") == versions["firefox"]:
    raise ValueError("Duplicate Firefox version")
for case in controls["cases"]:
    engine = case["name"]
    p = data / engine
    observed = json.loads((p / "results.json").read_text())
    if observed["name"] != engine or observed["version"] != case["version"]:
        raise ValueError("Browser version differs between flow and controls")
    if observed["saved"] in seen or observed["verifyDownloads"] != 0 or not (
        observed["build"]["hash"] == app == observed["transferred"]
        and observed["selectedForVerify"] == observed["selectedForRestore"] == observed["saved"]
    ):
        raise ValueError("Browser evidence mismatch")
    saved = compare(engine, p / "Atlas.bin", p / "Atlas.bin.keym", p / "Restored.bin", observed["saved"])
    seen.add(observed["saved"])
    changed = (p / "Changed.keym").read_bytes()
    if changed != saved[:-1] + bytes([saved[-1] ^ 1]):
        raise ValueError("Damage control must change one bit of this backup")
    require_rejection(saved, "incorrect-synthetic-password")
    require_rejection(changed, PASSWORD)
    results[-1].update(version=case["version"], transferred=observed["transferred"],
                       verifyDownloads=observed["verifyDownloads"], selectedForVerify=observed["selectedForVerify"],
                       selectedForRestore=observed["selectedForRestore"], wrongPasswordRejected=True, damagedRejected=True)

if len(sys.argv) > 1:
    p = Path(sys.argv[1])
    recorded = json.loads((p / "capture.json").read_text())
    if recorded["html"] != app:
        raise ValueError("Recording built with different HTML")
    compare("recording", p / "Atlas.zip", p / "Atlas.zip.keym", p / "Restored.zip", recorded["backup"])
summary.write_text(json.dumps(dict(status="passed", app=app, results=results), indent=2)+"\n")
