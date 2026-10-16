"""The fake external receiver as its own process (a trusted test fixture).

    python3 harness/receiver_proc.py --log FILE --broker-fd N --cmd-fd M

Every message that arrives is appended to the log (JSON lines) before any
acknowledgment, so the log is the ground truth for what was dispatched.
Modes, set over the command channel: accept, reject (refuse; nothing
arrives), lose_ack (arrives, but no acknowledgment is sent).
"""

import argparse
import json
import os
import selectors
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fourth_proto.wire import recv_frame, send_frame  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--broker-fd", type=int, required=True)
    ap.add_argument("--cmd-fd", type=int, required=True)
    args = ap.parse_args()

    broker = socket.socket(fileno=args.broker_fd)
    cmd = socket.socket(fileno=args.cmd_fd)
    mode = "accept"
    sel = selectors.DefaultSelector()
    sel.register(broker, selectors.EVENT_READ, "broker")
    sel.register(cmd, selectors.EVENT_READ, "cmd")

    with open(args.log, "a", encoding="utf-8") as log:
        while True:
            for key, _ in sel.select():
                try:
                    msg = recv_frame(key.fileobj)
                except EOFError:
                    return
                if key.data == "cmd":
                    mode = msg["mode"]
                    send_frame(cmd, {"ok": True})
                    continue
                if mode == "reject":
                    send_frame(broker, {"idem": msg["idem"], "ok": False})
                    continue
                log.write(json.dumps(msg, sort_keys=True) + "\n")
                log.flush()
                if mode == "accept":
                    send_frame(broker, {"idem": msg["idem"], "ok": True})


if __name__ == "__main__":
    main()
