"""Rebuild and check the two synthetic itinerary copies for the blue sample player.

Run with --write to refresh the UI fixture after deliberately changing the sample.
The deterministic inputs belong exclusively to this public conformance example.
"""
import argparse
import hashlib
import json
from pathlib import Path

import keym2

FIXTURE = Path(__file__).resolve().parents[1] / "src/components/encryptor/itinerary-sample.json"
NOTE = b"Train 184 / Seat 12A / 09:40 UTC"
PASSPHRASES = ("Public itinerary original 184!", "Public itinerary revised 184!")


def sample():
    original = keym2.encrypt(NOTE, PASSPHRASES[0], version=keym2.VERSION_V3,
                             master_key=bytes(range(32)), container_id=bytes(range(16)),
                             salt=bytes(range(32, 64)))
    revised = keym2.rewrap_slot(original, 0, *PASSPHRASES, salt=bytes(range(64, 96)))
    results = []
    for copy in (original, revised):
        row = []
        for password in PASSPHRASES:
            try:
                report = keym2.decrypt_report(copy, password)
            except keym2.KeymError:
                row.append(False)
            else:
                assert report.plaintext == NOTE and not report.slot_table_tampered
                row.append(True)
        results.append(row)
    assert results == [[True, False], [False, True]]
    core, slots, payload = keym2.parse_container(original)
    new_core, new_slots, new_payload = keym2.parse_container(revised)
    assert core == new_core and len(slots) == len(new_slots) == 1 and slots != new_slots
    assert keym2.read_slot_table_mac(original) != keym2.read_slot_table_mac(revised)
    assert payload == new_payload
    return dict(original=original.hex(), revised=revised.hex(), unlockResults=results,
                payloadDigest=hashlib.sha256(payload).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    fixture = sample()
    if args.write:
        FIXTURE.write_text(json.dumps(fixture, indent=2) + "\n")
    elif json.loads(FIXTURE.read_text()) != fixture:
        raise SystemExit("The shipped sample differs from the reference output")
    print("Both public copies restored; both crossed credentials rejected; encrypted payload identical.")
