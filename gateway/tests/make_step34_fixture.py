"""Run with step 34's own purser, on a disposable copy of saved step 33 state."""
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
        if request.body == b"held":
            raise LostAck("synthetic loss before receipt")
        return lambda: {"status": 200, "headers": {}, "body": credential.value.encode()}


if __name__ == "__main__":
    state = Path(sys.argv[1]).resolve()
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=state / "broker.db", http_client=Provider())
    assert b.schema["to"] == 3
    b.register_peer("api-agent")
    root = b.issue_root("http-person", ops={"derive", "http"}, endpoints={"POST https://api.example/"},
                        expires_in=4000, pools={"policy:http-fixture": 5})
    handle = b.derive("http-person", root, for_peer="api-agent", ops={"http"},
                      endpoints={"POST https://api.example/"}, expires_in=3000)
    accepted = b.http_send("api-agent", handle, method="POST", url="https://api.example/echo-auth", body=b"accepted", idem="http-accepted")
    held = b.http_send("api-agent", handle, method="POST", url="https://api.example/echo-auth", body=b"held", idem="http-held")
    assert accepted["status"] == "accepted" and held["status"] == "uncertain"
    (state / "http.json").write_text(json.dumps({"handle": handle, "accepted": accepted, "held": held}), newline="\n")
    path = state / "handles.json"
    handles = json.loads(path.read_text())
    handles["journal_entries"] = len(b.journal.entries)
    path.write_text(json.dumps(handles), newline="\n")
    b.db.close()
    backup = Path(b.schema["backup"]).resolve()
    assert backup.parent == state and backup.name.startswith("broker.db.v2-")
    backup.unlink()  # Only this disposable generator's copy; no real state or backup.
