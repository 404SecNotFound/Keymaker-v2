"""Optional offline exercise of the real ots client with synthetic calendars and Core."""
import hashlib
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile


def simulate(root):
    # Deny socket use even if a future client stops using one of the adapters.
    def no_network(event, args):
        if event.startswith("socket."):
            raise RuntimeError("Unexpected network operation in timestamp rehearsal")

    sys.addaudithook(no_network)
    import bitcoin.rpc
    from bitcoin.core import CBlockHeader
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
    from opentimestamps.core.op import OpAppend, OpSHA256
    from opentimestamps.core.timestamp import Timestamp
    import otsclient.cmds
    import otsclient.ots

    class Calendar:
        def __init__(self, url):
            self.url = url

        def submit(self, digest, timeout):
            assert len(digest) == 32
            stamp = Timestamp(digest)
            stamp.attestations.add(PendingAttestation("https://alice.btc.calendar.opentimestamps.org"))
            return stamp

        def get_timestamp(self, digest, timeout):
            assert sys.argv[3] == "upgrade"
            stamp = Timestamp(digest)
            if (root / "ready").exists():
                tip = stamp.ops.add(OpAppend(b"local fixture")).ops.add(OpSHA256())
                tip.attestations.add(BitcoinBlockHeaderAttestation(123))
            else:
                stamp.attestations.add(PendingAttestation(self.url))
            return stamp

    class Core:
        def __init__(self, service_url):
            assert service_url is None

        def getblockcount(self):
            return 200

        def getblockhash(self, height):
            assert height == 123
            return b"synthetic"

        def getblockheader(self, block):
            assert block == b"synthetic"
            return CBlockHeader(hashMerkleRoot=(root / "root").read_bytes(), nTime=1767225600)

    otsclient.cmds.remote_calendar = Calendar
    bitcoin.rpc.Proxy = Core
    otsclient.ots.main()


def rehearse(root):
    from opentimestamps.core.serialize import BytesDeserializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile

    scripts = Path(__file__).resolve().parent
    source = scripts / "fixtures" / "pq"
    assets = root / "assets"
    assets.mkdir()
    tag = "v9.9.7"
    archive = "keymaker-v9.9.7.tar.gz"
    shutil.copyfile(source / archive, assets / archive)
    shutil.copyfile(source / "release-v9.9.7-SHA256SUMS.txt", assets / "SHA256SUMS")
    expected = (source / "release-v9.9.7.statement").read_bytes()
    pending = assets / "RELEASE-STATEMENT.pending.ots"
    proof = assets / "RELEASE-STATEMENT.ots"

    # Only this process tree sees the shim. No real node, config or wallet.
    tool = root / "ots"
    args = [sys.executable, "-I", str(Path(__file__).resolve()), "--client", str(root)]
    tool.write_text('#!/bin/sh\nexec ' + shlex.join(args) + ' "$@"\n')
    tool.chmod(0o700)
    node = shutil.which("node")
    if not node:
        raise RuntimeError("Node.js is required")

    def run(action, want, *, commit="7" * 40, code=0):
        cmd = [node, scripts / "release-timestamp.mjs", action, tag, commit, assets]
        if action != "verify":
            cmd.append("--allow-calendars")
        result = subprocess.run(cmd, env={"PATH": str(root), "HOME": str(root)}, text=True,
                                capture_output=True, timeout=90)
        output = (result.stdout + result.stderr).strip()
        if result.returncode != code or want not in output:
            raise AssertionError((result.returncode, output))
        print("PASS", action, output)

    run("stamp", "PENDING")
    raw = pending.read_bytes()
    detached = DetachedTimestampFile.deserialize(BytesDeserializationContext(raw))
    assert detached.file_digest == hashlib.sha256(expected).digest()
    commitments = {msg for msg, _ in detached.timestamp.all_attestations()}
    assert len(commitments) == 1 and detached.file_digest not in commitments
    run("upgrade", "No completed proof", code=1)
    (root / "ready").touch()
    (root / "root").write_bytes(bytes(32))
    run("upgrade", "unverified", code=1)
    assert pending.read_bytes() == raw and not proof.exists()
    (root / "root").write_bytes(hashlib.sha256(commitments.pop() + b"local fixture").digest())
    run("upgrade", "block 123")
    final = proof.read_bytes()
    run("verify", "block 123")
    run("verify", "exact release", commit="8" * 40, code=1)
    # Change only the gzip timestamp. All unpacked files and hashes still match.
    archive_bytes = (assets / archive).read_bytes()
    modified = bytearray(archive_bytes)
    modified[4] ^= 1
    (assets / archive).write_bytes(modified)
    run("verify", "exact release", code=1)
    (assets / archive).write_bytes(archive_bytes)
    assert final == proof.read_bytes() and raw == pending.read_bytes()
    proof.write_bytes(final + b"\x00")
    run("verify", "Unreadable", code=1)
    proof.write_bytes(raw)
    run("verify", "unverified", code=1)
    print("Synthetic headers only. No live calendar or Bitcoin verification.")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    if sys.argv[1:2] == ["--client"]:
        directory = Path(sys.argv[2])
        del sys.argv[1:3]
        simulate(directory)
    else:
        with tempfile.TemporaryDirectory() as directory:
            rehearse(Path(directory).resolve())
