"""Executed only with archived step 36 code and disposable synthetic state."""
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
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
    assert b.schema["to"] == 5
    # PUBLIC deterministic fixture material, never a real person's private key.
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    b.register_human("fixture-person", key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    b.root_requests.caps = limits({"ops": ["http"], "max_seconds": 3600, "budgets": {"http": 3}})
    scope = {"ops": ["http"], "accounts": ["fixture-person/api"],
             "endpoints": ["POST https://fixture35.example/"], "budget": 2, "expires_in": 1000}
    requests = {}
    for idem in ("approved36", "pending36"):
        rid = b.root_requests.request("fixture-client", "fixture-person", scope, idem)["request"]
        if idem == "approved36":
            shown = b.root_requests.show("fixture-person", rid)
            digest = display.digest(shown["display"])
            signature = key.sign(root_message(rid, shown["fingerprint"], digest, True))
            b.root_requests.decide("fixture-person", rid, True, digest, signature)
        requests[idem] = rid
    b.db.execute("INSERT OR REPLACE INTO meta VALUES('signed_roots','1')")
    (state / "roots36.json").write_text(json.dumps(requests), newline="\n")
    handles_path = state / "handles.json"
    handles = json.loads(handles_path.read_text())
    handles["journal_entries"] = len(b.journal.entries)
    handles_path.write_text(json.dumps(handles), newline="\n")
    b.db.close()
    backup = Path(b.schema["backup"]).resolve()
    assert backup.parent == state and backup.name.startswith("broker.db.v4-")
    backup.unlink()  # Only this generator's synthetic migration backup.
