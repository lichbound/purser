"""Driver launched with archived step 33 purser, not today's implementation."""
import sys
from pathlib import Path
from purser.broker import Broker
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore

if __name__ == "__main__":
    path = Path(sys.argv[1])
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=path / "broker.db")
    assert b.schema["to"] == 2
    b.db.close()
    for copy in path.glob("*.bak"):
        copy.unlink()
