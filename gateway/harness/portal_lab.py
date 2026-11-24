"""The portal (D33) as a browser sees it, for tests: a lab certificate and an HTTPS client.

The client speaks real TLS to the portal's port and sends the Host and Origin
a browser would send for the configured origin, whatever port the test bound.
It never imports the broker.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import http.client
import ipaddress
import json
import ssl
from pathlib import Path

HOST = "portal.test"
ORIGIN = f"https://{HOST}:8755"


def make_cert(directory: Path, host: str = HOST) -> tuple[Path, Path]:
    """A self-signed certificate naming `host`, for the portal's TLS in a lab."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    directory.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = directory / "portal-cert.pem", directory / "portal-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    key_path.chmod(0o600)
    return cert_path, key_path


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Response:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body

    def json(self):
        return json.loads(self.body)


class Browser:
    """One browser tab on the portal: its session token, if signed in."""

    def __init__(self, port: int, cafile: Path, host: str = HOST, origin: str = ORIGIN,
                 tls_version=ssl.TLSVersion.TLSv1_3):
        self.port, self.host_header, self.origin = port, origin.removeprefix("https://"), origin
        self.ctx = ssl.create_default_context(cafile=str(cafile))
        self.ctx.check_hostname = False  # we connect to 127.0.0.1; the chain is still verified
        self.ctx.maximum_version = tls_version
        self.token = None

    def request(self, method, path, body=None, headers=None, *, host=None, origin="same",
                portal_header=True, auth=True) -> Response:
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.ctx, timeout=10)
        h = {"Host": host or self.host_header}
        if auth and self.token:
            h["Authorization"] = f"Bearer {self.token}"
        if method == "POST":
            if origin:
                h["Origin"] = self.origin if origin == "same" else origin
            if portal_header:
                h["X-Purser-Portal"] = "1"
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        data = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
        if method == "POST" and data is None:
            data = b"{}"
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for k, v in h.items():
                conn.putheader(k, v)
            if data is not None:
                conn.putheader("Content-Length", str(len(data)))
            conn.endheaders(data)
            r = conn.getresponse()
            return Response(r.status, dict(r.getheaders()), r.read())
        finally:
            conn.close()

    def get(self, path, **kw) -> Response:
        return self.request("GET", path, **kw)

    def post(self, path, body=None, **kw) -> Response:
        return self.request("POST", path, body, **kw)

    def assertion_for(self, passkey, **overrides) -> dict:
        """Begin a sign-in and have `passkey` sign its challenge, as the browser would."""
        begin = self.post("/api/signin/begin").json()
        a = passkey.assert_(unb64url(begin["challenge"]), **overrides)
        return {"id": begin["id"], "credential_id": passkey.credential_id,
                **{k: b64url(v) for k, v in a.items()}}

    def sign_in(self, passkey, **overrides) -> Response:
        r = self.post("/api/signin/finish", self.assertion_for(passkey, **overrides))
        if r.status == 200:
            self.token = r.json()["token"]
        return r


    def enroll(self, phone, code, *, label="", reported_id=None, **bad) -> Response:
        """Create `phone`'s passkey on the portal and enroll it with a pairing code, as the page does."""
        begin = self.post("/api/enroll/begin").json()
        created = phone.create(unb64url(begin["challenge"]), **bad)
        return self.post("/api/enroll/finish", {
            "id": begin["id"], "code": code, "label": label,
            "credential_id": reported_id or created["credential_id"],
            "client_data_json": b64url(created["client_data_json"]),
            "authenticator_data": b64url(created["authenticator_data"])})


def challenge_digest(nonce_id: str) -> bytes:
    """What the portal asks a passkey to sign for a sign-in (its documented form)."""
    return hashlib.sha256(b"purser-portal-signin-v1\n" + unb64url(nonce_id)).digest()
