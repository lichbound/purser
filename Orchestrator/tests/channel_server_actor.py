"""Separate-process channel target for adversarial TLS tests."""

import argparse
from pathlib import Path
import socket

from bosun.channel import ChannelServer
from bosun.client import receive, transmit
from bosun.client import ReplyLost
from bosun.tls import certificate


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fd", type=int)
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--vuln", default="")
    options = parser.parse_args()
    cert, key, pin = certificate(options.directory / "tls")
    control = socket.socket(fileno=options.fd)
    server = ChannelServer(options.directory, cert, key, port=0,
                           vulnerabilities=[options.vuln] if options.vuln else [])
    transmit(control, {"port": server.port, "pin": pin})
    try:
        while True:
            command = receive(control)
            if command["op"] == "stop":
                break
            if command["op"] == "prepare":
                result = {"token": server.prepare(command["peer"], command.get("ttl", 600))}
            elif command["op"] == "expire":
                with server.lock:
                    server.db.execute("UPDATE workers SET expires=0 WHERE peer=?", (command["peer"],))
                result = {}
            elif command["op"] == "state":
                with server.lock:
                    result = {"workers": server.db.execute("SELECT peer,used,public FROM workers").fetchall()}
            elif command["op"] == "frame":
                try:
                    result = {"message": server.proxy(command["peer"])._connection().receive()}
                except ReplyLost:
                    result = {"refused": True}
            elif command["op"] == "restart":
                server.close()
                server = ChannelServer(options.directory, cert, key, port=0)
                result = {"port": server.port}
            else:
                raise ValueError("test control")
            transmit(control, result)
    finally:
        server.close()
        control.close()


if __name__ == "__main__":
    main()
