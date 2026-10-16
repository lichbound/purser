"""The fake external receiver as its own process (a trusted test fixture).

    python3 harness/receiver_proc.py --log FILE --broker-fd N --cmd-fd M

Every message that arrives is appended to the log (JSON lines) before any
acknowledgment, so the log is the ground truth for what was dispatched.
Mail frames ({"mail": true, "recipients", "raw", "idem"}) behave like a
relay: the logged envelope is exactly who gets a copy.
Modes, set over the command channel: accept, reject (refuse; nothing
arrives), lose_ack (arrives, but no acknowledgment is sent), slow (arrives;
acknowledged after a delay).

Reconciliation contract: {"query": id} is answered with whether a message
with that ID ever arrived, including before this process restarted (the
log is reread at startup). Queries are answered in every mode.
"""

import argparse
import json
import os
import selectors
import socket
import sys
import threading
import time

SLOW_ACK_SECONDS = 1.5
REFUSAL_DELAY = 0.3  # refusals come back late, so replies arrive out of order

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fourth_proto.wire import recv_frame, send_frame  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--broker-fd", type=int, required=True)
    ap.add_argument("--cmd-fd", type=int, required=True)
    args = ap.parse_args()

    broker = socket.socket(fileno=args.broker_fd)
    send_lock = threading.Lock()

    def reply(obj, delay=0.0):
        def go():
            with send_lock:
                send_frame(broker, obj)
        if delay:
            threading.Timer(delay, go).start()
        else:
            go()
    cmd = socket.socket(fileno=args.cmd_fd)
    mode = "accept"
    refuse = set()  # recipients this receiver refuses, whatever the mode
    sel = selectors.DefaultSelector()
    sel.register(broker, selectors.EVENT_READ, "broker")
    sel.register(cmd, selectors.EVENT_READ, "cmd")

    seen = set()
    if os.path.exists(args.log):
        with open(args.log, encoding="utf-8") as f:
            seen = {json.loads(line)["idem"] for line in f if line.strip()}

    with open(args.log, "a", encoding="utf-8") as log:
        while True:
            for key, _ in sel.select():
                try:
                    msg = recv_frame(key.fileobj)
                except EOFError:
                    return
                if key.data == "cmd":
                    if "refuse" in msg:
                        refuse = set(msg["refuse"])
                    else:
                        mode = msg["mode"]
                    send_frame(cmd, {"ok": True})
                    continue
                if "query" in msg:
                    reply({"idem": msg["query"], "arrived": msg["query"] in seen})
                    continue
                targets = msg.get("recipients") or [msg.get("recipient")]
                if mode == "reject":
                    reply({"idem": msg["idem"], "ok": False})
                    continue
                if refuse & set(targets):
                    reply({"idem": msg["idem"], "ok": False}, delay=REFUSAL_DELAY)
                    continue
                log.write(json.dumps(msg, sort_keys=True) + "\n")
                log.flush()
                seen.add(msg["idem"])
                if mode == "slow":
                    time.sleep(SLOW_ACK_SECONDS)
                if mode in ("accept", "slow"):
                    reply({"idem": msg["idem"], "ok": True})


if __name__ == "__main__":
    main()
