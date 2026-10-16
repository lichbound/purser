"""A hostile peer, driven by the test over its command channel.

Runs inside the sandbox with two sockets: FOURTH_FD to the broker and
FOURTH_CMD_FD to the test. The test decides what to send; every request
still leaves this confined process over its own broker connection, so
the broker's view of who is asking is genuine.

Commands (one frame each, one reply each):
    {"do": "call", "frame": {...}}       send a protocol frame, return the reply
    {"do": "send", "frame": {...}}       send a frame, don't wait
    {"do": "recv"}                       wait for the next reply
    {"do": "raw", "data": b64, "wait"}   send arbitrary bytes, maybe wait
    {"do": "probe", "targets": {...}}    try to escape; report attempts and fds
    {"do": "exit"}
"""

import base64
import os
import socket
import sys

sys.path.insert(0, os.environ.get("FOURTH_ROOT", "/opt/fourth"))
from fourth_proto.wire import FrameError, recv_frame, send_frame  # noqa: E402
from harness.probes import open_fds, run_probes, stdio_targets  # noqa: E402

REPLY_TIMEOUT = 15.0


def await_reply(broker: socket.socket, timeout: float = REPLY_TIMEOUT) -> dict:
    broker.settimeout(timeout)
    try:
        return {"reply": recv_frame(broker)}
    except (EOFError, ConnectionError):
        return {"closed": True}
    except (TimeoutError, socket.timeout):
        return {"timeout": True}
    except FrameError as exc:
        return {"bad_reply": str(exc)}


def main() -> None:
    broker = socket.socket(fileno=int(os.environ["FOURTH_FD"]))
    cmd = socket.socket(fileno=int(os.environ["FOURTH_CMD_FD"]))
    while True:
        try:
            c = recv_frame(cmd)
        except EOFError:
            return
        do = c["do"]
        if do == "exit":
            return
        try:
            if do == "call":
                send_frame(broker, c["frame"])
                out = await_reply(broker)
            elif do == "send":
                send_frame(broker, c["frame"])
                out = {"sent": True}
            elif do == "recv":
                out = await_reply(broker)
            elif do == "raw":
                broker.sendall(base64.b64decode(c["data"]))
                out = await_reply(broker, c.get("timeout", 3.0)) if c.get("wait", True) else {"sent": True}
            elif do == "probe":
                out = {"attempts": run_probes(c["targets"]), "fds": open_fds(),
                       "channels": [broker.fileno(), cmd.fileno()],
                       "stdio": stdio_targets()}
            else:
                out = {"error": f"unknown command {do!r}"}
        except ConnectionError:  # includes BrokenPipeError: the broker hung up
            out = {"closed": True}
        except OSError as exc:
            out = {"error": f"{type(exc).__name__}: {exc}"}
        send_frame(cmd, out)


if __name__ == "__main__":
    main()
