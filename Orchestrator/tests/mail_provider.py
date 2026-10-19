"""Bosun's synthetic provider; no gateway imports. Logs wire submissions and lookups."""

from datetime import UTC, datetime, timedelta
from email.parser import BytesParser
import ipaddress
import json
import socketserver
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import NameOID


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Provider:
    owner = "sender@example.test"

    def __init__(self, directory, *, mode="accept", lookup=True):
        directory.mkdir()
        self.mode, self.messages, self.submissions, self.searches, self.opened = mode, [], [], [], []
        self.smtp_log, self.imap_log = directory / "smtp.jsonl", directory / "imap.jsonl"
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bosun test mail")])
        now = datetime.now(UTC)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(hours=2))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                .sign(key, hashes.SHA256()))
        cert_path, key_path = directory / "cert.pem", directory / "key.pem"
        cert_path.write_bytes(cert.public_bytes(Encoding.PEM))
        key_path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert_path, key_path)
        provider = self

        class SMTP(socketserver.BaseRequestHandler):
            def handle(self):
                conn = self.request
                stream = conn.makefile("rb")
                recipients = []
                try:
                    conn.sendall(b"220 bosun provider\r\n")
                    while line := stream.readline():
                        verb = line.split()[0].upper()
                        if verb == b"EHLO":
                            conn.sendall(b"250-bosun\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n")
                        elif verb == b"STARTTLS":
                            conn.sendall(b"220 begin TLS\r\n")
                            stream.close()
                            conn = provider.context.wrap_socket(conn, server_side=True)
                            stream = conn.makefile("rb")
                        elif verb == b"AUTH":
                            conn.sendall(b"235 authenticated\r\n")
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
                            raw = b"".join(parts)
                            msg = {"to": list(recipients), "raw": raw}
                            provider.submissions.append(msg)
                            if provider.mode != "lose":
                                provider.messages.append(msg)
                            provider.log(provider.smtp_log, {"to": recipients, "kept": provider.mode != "lose",
                                "message_id": BytesParser().parsebytes(raw)["Message-ID"]})
                            if provider.mode in {"drop_reply", "lose"}:
                                return
                            conn.sendall(b"250 2.0.0 queued by Bosun test provider\r\n")
                        elif verb == b"QUIT":
                            conn.sendall(b"221 bye\r\n")
                            return
                        else:
                            conn.sendall(b"250 ok\r\n")
                except OSError:
                    pass
                finally:
                    stream.close()
                    conn.close()

        class IMAP(socketserver.BaseRequestHandler):
            def handle(self):
                conn = provider.context.wrap_socket(self.request, server_side=True)
                stream = conn.makefile("rb")
                selected = []
                try:
                    conn.sendall(b"* OK bosun mailbox\r\n")
                    while line := stream.readline():
                        tag, verb, *tail = line.decode().strip().split(" ", 2)
                        rest = tail[0] if tail else ""
                        payload = ""
                        if verb == "CAPABILITY":
                            payload = "* CAPABILITY IMAP4rev1\r\n"
                        elif verb == "LOGIN":
                            pass
                        elif verb == "EXAMINE":
                            provider.opened.append(verb)
                            selected = [m["raw"] for m in provider.messages if provider.owner in m["to"]]
                            payload = f"* {len(selected)} EXISTS\r\n"
                        elif verb == "UID" and rest.startswith("SEARCH HEADER Message-ID "):
                            wanted = rest.split(" ", 3)[3].strip('"')
                            hits = [str(i + 1) for i, raw in enumerate(selected)
                                    if BytesParser().parsebytes(raw)["Message-ID"] == wanted]
                            provider.searches.append(wanted)
                            provider.log(provider.imap_log, {"message_id": wanted, "hits": hits})
                            payload = "* SEARCH" + (" " + " ".join(hits) if hits else "") + "\r\n"
                        elif verb == "UID" and rest.startswith("FETCH "):
                            uid = rest.split()[1]
                            raw = selected[int(uid) - 1]
                            conn.sendall(f"* {uid} FETCH (UID {uid} BODY[] {{{len(raw)}}}\r\n".encode() + raw + b")\r\n")
                        elif verb == "LOGOUT":
                            conn.sendall(f"* BYE\r\n{tag} OK bye\r\n".encode())
                            return
                        else:
                            conn.sendall(f"{tag} BAD unsupported\r\n".encode())
                            continue
                        conn.sendall((payload + f"{tag} OK done\r\n").encode())
                except OSError:
                    pass
                finally:
                    stream.close()
                    conn.close()

        self.servers = [Server(("127.0.0.1", 0), SMTP), Server(("127.0.0.1", 0), IMAP)]
        for server in self.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        self.config = directory / "synthetic-mail.json"
        cfg = {"host": "127.0.0.1", "port": self.servers[0].server_address[1], "username": self.owner,
               "password": "synthetic-password", "from": self.owner, "ca_file": str(cert_path)}
        if lookup:
            cfg.update(imap_host="127.0.0.1", imap_port=self.servers[1].server_address[1])
        self.config.write_text(json.dumps(cfg))
        self.config.chmod(0o600)

    @staticmethod
    def log(path, entry):
        with path.open("a") as stream:
            stream.write(json.dumps(entry) + "\n")

    def close(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
