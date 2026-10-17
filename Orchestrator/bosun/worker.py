"""Worker entry point. Private session material exists only in this process/state."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from .client import PurserError, ReplyLost, WireClient, decode, encode, receive, transmit
from .recovery import RecoveryRequired
from .workflow import Job, MAX_BYTES, deterministic_worker, digest


def save(path, value):
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def identity(directory, config):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if directory.is_symlink():
        raise ValueError("worker state cannot be a symlink")
    import fcntl
    lock = os.open(directory / "lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    path = directory / "identity.json"
    if path.exists():
        saved = json.loads(path.read_text())
        if any(saved[n] != config[n] for n in ("address", "pin", "peer")):
            raise ValueError("worker identity configuration changed")
    else:
        key = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        saved = {n: config[n] for n in ("address", "pin", "peer", "code")}
        saved.update(key=encode(key), pending=True)
        save(path, saved)  # Durable BEFORE an enrollment that could consume its code.
    client = WireClient(saved["address"], saved["pin"], saved["peer"], decode(saved["key"]))
    try:
        client.negotiate()  # Also recovers enrollment whose response was lost.
    except PurserError as exc:
        if not saved["pending"] or exc.reason != "unknown_session" or not saved.get("code"):
            raise
        client.close()
        client, _ = WireClient.enroll(saved["address"], saved["pin"], saved["code"],
                                      key_bytes=decode(saved["key"]))
        if client.peer != saved["peer"]:
            raise ValueError("enrolled peer differs from invitation")
        client.negotiate()
    saved.update(pending=False, code=None)
    save(path, saved)
    return client, lock


def compute(client, write_handle, args):
    def read(object, version):
        data = decode(client.read(args["read_handle"], object, version)["data"])
        if len(data) > MAX_BYTES:
            raise RecoveryRequired("input exceeds report limit")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RecoveryRequired("report input must be UTF-8") from exc
        return data

    def write(data):
        if len(data) > MAX_BYTES:
            raise RecoveryRequired("output exceeds report limit")
        result = client.write(write_handle, args["output"], args["base"], encode(data), args.get("idem"))
        return {"object": args["output"], "version": result["version"], "digest": digest(data)}

    return deterministic_worker(Job(args["role"], args["inputs"], args["output"], args["base"], read, write))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fd", type=int, required=True)
    parser.add_argument("--state", type=Path, required=True)
    options = parser.parse_args()
    pipe = socket.socket(fileno=options.fd)
    client, lock = None, None
    try:
        config = json.loads(os.environ.pop("BOSUN_BOOTSTRAP"))
        client, lock = identity(options.state, config)
        transmit(pipe, {"ready": client.peer})
        allowed = {"hello", "obj.read", "obj.write", "mail.send", "status.get", "approval.request", "approval.status"}
        while True:
            request = receive(pipe)
            rid = request["id"]
            try:
                op, handle, args = request["op"], request["handle"], request["args"]
                if op == "compute":
                    result = compute(client, handle, args)
                elif op in allowed:
                    result = client.call(op, handle, args)
                else:
                    raise ValueError("unsupported worker operation")
                transmit(pipe, {"re": rid, "result": result})
            except PurserError as exc:
                transmit(pipe, {"re": rid, "error": {"code": exc.code, "reason": exc.reason, "decision": exc.decision}})
            except ReplyLost:
                transmit(pipe, {"re": rid, "lost": True})
            except (RecoveryRequired, ValueError) as exc:
                transmit(pipe, {"re": rid, "paused": str(exc)})
    except (OSError, ConnectionError):
        pass
    finally:
        if client:
            client.close()
        if lock is not None:
            os.close(lock)
        pipe.close()


if __name__ == "__main__":
    main()
