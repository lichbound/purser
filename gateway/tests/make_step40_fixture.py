"""Executed only with archived step 40 code and disposable synthetic state."""
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from purser import display
from purser.broker import Broker
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.remote import root_message
from purser.root_requests import limits
from purser.store import VersionedStore

if __name__ == "__main__":
    state = Path(sys.argv[1]).resolve()
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=state / "broker.db")
    assert b.schema["to"] == 6
    # PUBLIC deterministic fixture material (enrolled by the step 36 fixture), never a real key.
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    b.root_requests.caps = limits({"ops": ["read"], "max_seconds": 3600, "budgets": {}})
    # A signed root naming a document, made before documents had owners (D31).
    scope = {"ops": ["read"], "objects": ["obj-fixture40"], "budget": 0, "expires_in": 3000}
    rid = b.root_requests.request("fixture-client", "fixture-person", scope, "approved40")["request"]
    shown = b.root_requests.show("fixture-person", rid)
    digest = display.digest(shown["display"])
    b.root_requests.decide("fixture-person", rid, True, digest,
                           key.sign(root_message(rid, shown["fingerprint"], digest, True)))
    (state / "roots40.json").write_text(json.dumps({"approved40": rid}), newline="\n")
    handles_path = state / "handles.json"
    handles = json.loads(handles_path.read_text())
    handles["journal_entries"] = len(b.journal.entries)
    handles_path.write_text(json.dumps(handles), newline="\n")
    b.db.close()
    backup = Path(b.schema["backup"]).resolve()
    assert backup.parent == state and backup.name.startswith("broker.db.v5-")
    backup.unlink()  # Only this generator's synthetic migration backup.
