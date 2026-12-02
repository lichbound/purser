"""The golden path's hermetic mailbox (D34-C1(7)): a loopback SMTP and IMAP server.

`bosun golden` runs it as a user service for its hermetic run, so the report's one
email goes through Purser's real mail tool, to a server on this machine, and
nowhere else. Purser imports it as an ordinary mail account (the person approves
the import on their phone), sends with STARTTLS and checks delivery over IMAP,
as it would with iCloud. Every message is kept in `messages.jsonl`, the
independent record the golden path's evidence reads.

    python3 -m bosun.golden_sink --directory DIR init     # certificate and config.json, once
    python3 -m bosun.golden_sink --directory DIR serve    # until stopped

It listens on 127.0.0.1 only and accepts any recipient: it is a sink, not a relay.
"""

from __future__ import annotations

import argparse
import base64
from datetime import UTC, datetime, timedelta
from email.parser import BytesParser
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socketserver
import ssl
import threading

SMTP_PORT, IMAP_PORT = 8725, 8726
OWNER = "golden@bosun-sink.test"


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _private(path: Path, data: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def init(directory, smtp_port=SMTP_PORT, imap_port=IMAP_PORT) -> Path:
    """A certificate for 127.0.0.1 and the mail configuration Purser imports. Made once."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    from cryptography.x509.oid import NameOID
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    config = directory / "config.json"
    if config.exists():
        return config
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bosun golden sink")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    (directory / "cert.pem").write_bytes(cert.public_bytes(Encoding.PEM))
    _private(directory / "key.pem", key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    cfg = {"host": "127.0.0.1", "port": smtp_port, "username": OWNER, "password": secrets.token_urlsafe(18),
           "from": OWNER, "ca_file": str((directory / "cert.pem").resolve()),
           "imap_host": "127.0.0.1", "imap_port": imap_port}
    _private(config, json.dumps(cfg).encode())
    return config


def messages(directory) -> list[dict]:
    """What the sink received: recipients, Message-ID, subject and the raw message."""
    path = Path(directory) / "messages.jsonl"
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        entry = json.loads(line)
        entry["raw"] = base64.b64decode(entry["raw"])
        out.append(entry)
    return out


class Sink:
    def __init__(self, directory):
        self.directory = Path(directory)
        cfg = json.loads((self.directory / "config.json").read_text())
        self.cfg, self.lock = cfg, threading.Lock()
        self.kept = [m["raw"] for m in messages(self.directory)]
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(self.directory / "cert.pem", self.directory / "key.pem")
        sink = self

        class SMTP(socketserver.BaseRequestHandler):
            def handle(self):
                conn, secure, authed = self.request, False, False
                stream = conn.makefile("rb")
                recipients = []
                try:
                    conn.sendall(b"220 bosun golden sink\r\n")
                    while line := stream.readline():
                        verb = (line.split() or [b""])[0].upper()
                        if verb in (b"EHLO", b"HELO"):
                            conn.sendall(b"250-bosun-sink\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"
                                         if not secure else b"250-bosun-sink\r\n250 AUTH PLAIN LOGIN\r\n")
                        elif verb == b"STARTTLS" and not secure:
                            conn.sendall(b"220 begin TLS\r\n")
                            stream.close()
                            conn = sink.context.wrap_socket(conn, server_side=True)
                            stream, secure = conn.makefile("rb"), True
                        elif verb == b"AUTH" and secure:
                            authed = sink.auth(line, stream, conn)
                            conn.sendall(b"235 authenticated\r\n" if authed else b"535 refused\r\n")
                        elif verb in (b"MAIL", b"RCPT", b"DATA") and not authed:
                            conn.sendall(b"530 authenticate first\r\n")
                        elif verb == b"MAIL":
                            recipients = []
                            conn.sendall(b"250 sender\r\n")
                        elif verb == b"RCPT":
                            recipients.append(line.decode().split(":", 1)[1].strip().strip("<>"))
                            conn.sendall(b"250 recipient\r\n")
                        elif verb == b"DATA":
                            conn.sendall(b"354 message\r\n")
                            parts = []
                            while (part := stream.readline()) not in {b".\r\n", b""}:
                                parts.append(part[1:] if part.startswith(b"..") else part)
                            sink.keep(recipients, b"".join(parts))
                            conn.sendall(b"250 2.0.0 kept by the golden sink\r\n")
                        elif verb == b"QUIT":
                            conn.sendall(b"221 bye\r\n")
                            return
                        else:
                            conn.sendall(b"250 ok\r\n")
                except (OSError, ValueError):
                    pass
                finally:
                    stream.close()
                    conn.close()

        class IMAP(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    conn = sink.context.wrap_socket(self.request, server_side=True)
                except (OSError, ssl.SSLError):
                    return
                stream = conn.makefile("rb")
                selected, authed = [], False
                try:
                    conn.sendall(b"* OK bosun golden sink\r\n")
                    while line := stream.readline():
                        tag, verb, *tail = (line.decode().strip().split(" ", 2) + ["", ""])[:3]
                        rest = tail[0]
                        payload = ""
                        if verb == "CAPABILITY":
                            payload = "* CAPABILITY IMAP4rev1\r\n"
                        elif verb == "LOGIN":
                            user, _, password = rest.partition(" ")
                            authed = (user.strip('"'), password.strip('"')) == (sink.cfg["username"],
                                                                                 sink.cfg["password"])
                            if not authed:
                                conn.sendall(f"{tag} NO refused\r\n".encode())
                                continue
                        elif not authed:
                            conn.sendall(f"{tag} NO login first\r\n".encode())
                            continue
                        elif verb in ("EXAMINE", "SELECT"):
                            with sink.lock:
                                selected = list(sink.kept)
                            payload = f"* {len(selected)} EXISTS\r\n"
                        elif verb == "UID" and rest.startswith("SEARCH HEADER Message-ID "):
                            wanted = rest.split(" ", 3)[3].strip('"')
                            hits = [str(i + 1) for i, raw in enumerate(selected)
                                    if BytesParser().parsebytes(raw)["Message-ID"] == wanted]
                            payload = "* SEARCH" + (" " + " ".join(hits) if hits else "") + "\r\n"
                        elif verb == "UID" and rest.startswith("FETCH "):
                            uid = rest.split()[1]
                            if not uid.isdigit() or not 1 <= int(uid) <= len(selected):
                                conn.sendall(f"{tag} NO no such message\r\n".encode())
                                continue
                            raw = selected[int(uid) - 1]
                            conn.sendall(f"* {uid} FETCH (UID {uid} BODY[] {{{len(raw)}}}\r\n".encode()
                                         + raw + b")\r\n")
                        elif verb == "LOGOUT":
                            conn.sendall(f"* BYE\r\n{tag} OK bye\r\n".encode())
                            return
                        else:
                            conn.sendall(f"{tag} BAD unsupported\r\n".encode())
                            continue
                        conn.sendall((payload + f"{tag} OK done\r\n").encode())
                except (OSError, ValueError):
                    pass
                finally:
                    stream.close()
                    conn.close()

        self.servers = [Server(("127.0.0.1", cfg["port"]), SMTP), Server(("127.0.0.1", cfg["imap_port"]), IMAP)]

    def auth(self, line, stream, conn) -> bool:
        words = line.decode().split()
        mechanism = words[1].upper() if len(words) > 1 else ""
        if mechanism == "PLAIN":
            if len(words) > 2:
                blob = words[2]
            else:
                conn.sendall(b"334 \r\n")
                blob = stream.readline().decode().strip()
            try:
                _, user, password = base64.b64decode(blob).decode().split("\0")
            except ValueError:
                return False
        elif mechanism == "LOGIN":
            conn.sendall(b"334 VXNlcm5hbWU6\r\n")
            user = base64.b64decode(stream.readline().strip()).decode()
            conn.sendall(b"334 UGFzc3dvcmQ6\r\n")
            password = base64.b64decode(stream.readline().strip()).decode()
        else:
            return False
        return (user, password) == (self.cfg["username"], self.cfg["password"])

    def keep(self, recipients, raw):
        header = BytesParser().parsebytes(raw, headersonly=True)
        entry = {"to": list(recipients), "message_id": header["Message-ID"], "subject": header["Subject"],
                 "at": datetime.now(UTC).isoformat(), "raw": base64.b64encode(raw).decode()}
        with self.lock:
            self.kept.append(raw)
            fd = os.open(self.directory / "messages.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as stream:
                stream.write(json.dumps(entry) + "\n")

    def start(self):
        for server in self.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        return self

    def close(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("command", choices=["init", "serve"])
    args = parser.parse_args(argv)
    if args.command == "init":
        print(init(args.directory))
        return 0
    sink = Sink(args.directory)
    print(f"golden sink: SMTP 127.0.0.1:{sink.cfg['port']}, IMAP 127.0.0.1:{sink.cfg['imap_port']}", flush=True)
    for server in sink.servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        sink.servers[0].serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
