"""Run with step 35's own purser, never importing the current gateway."""
import json
from pathlib import Path
import sys

from purser.broker import Broker
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver, LostAck
from purser.store import VersionedStore


class Provider:
    def send(self, request, credential, key):
        if request.body == b"held35":
            raise LostAck("synthetic held effect")
        return lambda: {"status": 200, "headers": {}, "body": b"completed35"}


if __name__ == "__main__":
    state = Path(sys.argv[1]).resolve()
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=state / "broker.db", http_client=Provider())
    assert b.schema["to"] == 4
    b.account_add("fixture-person/api", "http", {"origin": "https://fixture35.example"},
                  "Bearer public-synthetic-fixture35", header="Authorization", idempotent=True, window=3600)
    b.register_session("fixture-client", bytes(range(32)))  # Public synthetic session key, no private key saved.
    root = b.issue_root("fixture-person", ops={"derive", "http"}, endpoints={"POST https://fixture35.example/"},
                        accounts=["fixture-person/api"], expires_in=4000, pools={"policy:fixture35": 5})
    handle = b.derive("fixture-person", root, for_peer="fixture-client", ops={"http"},
                      accounts=["fixture-person/api"], endpoints={"POST https://fixture35.example/"}, expires_in=3000)
    completed = b.http_send("fixture-client", handle, method="POST", url="https://fixture35.example/echo-auth",
                            body=b"completed35", idem="completed35")
    held = b.http_send("fixture-client", handle, method="POST", url="https://fixture35.example/echo-auth",
                       body=b"held35", idem="held35")
    assert completed["status"] == "accepted" and held["status"] == "uncertain"
    (state / "http35.json").write_text(json.dumps({"handle": handle, "completed": completed, "held": held}), newline="\n")
    path = state / "handles.json"
    handles = json.loads(path.read_text())
    handles["journal_entries"] = len(b.journal.entries)
    path.write_text(json.dumps(handles), newline="\n")
    b.db.close()
    backup = Path(b.schema["backup"]).resolve()
    assert backup.parent == state and backup.name.startswith("broker.db.v3-")
    backup.unlink()  # Only the generator's disposable synthetic backup.
