"""What both sandboxed listeners share (step 65): `portal_web.py` and `agent_front.py`."""

from __future__ import annotations

import os
import ssl
import tempfile
from pathlib import Path

LISTEN_ENV, CHANNEL_ENV = "PURSER_LISTEN_FD", "PURSER_FD"  # the descriptors each is started with


def confinement() -> dict:
    """What this process is confined to, for the gateway to compare with its own."""
    return {"namespaces": {kind: os.readlink(f"/proc/self/ns/{kind}") for kind in ("user", "mnt", "pid", "net", "ipc")},
            "root": sorted(os.listdir("/"))}


def tls_context(cert: str, key: str) -> ssl.SSLContext:
    """TLS 1.3 with a certificate and key given as text. They're files only while OpenSSL reads them."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    with tempfile.TemporaryDirectory() as d:
        paths = [Path(d) / name for name in ("cert.pem", "key.pem")]
        for path, text in zip(paths, (cert, key)):
            path.touch(mode=0o600)
            path.write_text(text)
        tls.load_cert_chain(*paths)
    return tls
