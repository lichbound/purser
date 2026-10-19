"""Can the service's tools be reached? Checked without performing any effect (D28, phase 3).

- **Mail server:** connect, STARTTLS (the certificate checked), log in, quit.
  No MAIL command is ever sent, so nothing can be delivered.
- **IMAP mailbox** (mail evidence, D26): connect over TLS, log in, examine
  the evidence folder read-only, log out.
- **HTTP origins** with a stored credential: a TCP connection and, for
  https, a TLS handshake with the certificate checked. No request is sent,
  so the credential isn't either.

Each check returns `{"ok": bool, "detail": str, "seconds": float}`. A
failure is information for the operator; it changes no authority.
"""

from __future__ import annotations

import imaplib
import smtplib
import socket
import ssl
import time
from urllib.parse import urlsplit


def _timed(check) -> dict:
    started = time.monotonic()
    try:
        detail = check()
        ok = True
    except Exception as exc:  # noqa: BLE001  (any failure is the answer)
        detail, ok = f"{type(exc).__name__}: {exc}"[:300], False
    return {"ok": ok, "detail": detail, "seconds": round(time.monotonic() - started, 2)}


def _context(cfg: dict) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=cfg.get("ca_file"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def check_smtp(cfg: dict, timeout: float = 15.0) -> dict:
    def check():
        server = smtplib.SMTP(timeout=timeout)
        server._host = cfg["host"]  # STARTTLS checks the certificate against it
        try:
            server.connect(cfg["host"], cfg["port"])
            server.ehlo()
            if not server.has_extn("starttls"):
                raise RuntimeError("no STARTTLS offered")
            server.starttls(context=_context(cfg))
            server.ehlo()
            server.login(cfg["username"], cfg["password"])
            return "STARTTLS and login ok"
        finally:
            try:
                server.quit()
            except (smtplib.SMTPException, OSError):
                server.close()
    return _timed(check)


def check_imap(cfg: dict, timeout: float = 15.0) -> dict:
    def check():
        imap = imaplib.IMAP4_SSL(cfg["imap_host"], cfg["imap_port"], ssl_context=_context(cfg),
                                 timeout=timeout)
        try:
            imap.login(cfg["username"], cfg["password"])
            code, _ = imap.select(f'"{cfg["imap_folder"]}"', readonly=True)
            if code != "OK":
                raise RuntimeError(f"can't examine {cfg['imap_folder']}")
            return f"login ok; {cfg['imap_folder']} examined read-only"
        finally:
            try:
                imap.logout()
            except (imaplib.IMAP4.error, OSError):
                pass
    return _timed(check)


def check_origin(origin: str, timeout: float = 10.0) -> dict:
    def check():
        parts = urlsplit(origin)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        with socket.create_connection((parts.hostname, port), timeout=timeout) as sock:
            if parts.scheme != "https":
                return "TCP connection ok (no request sent)"
            with ssl.create_default_context().wrap_socket(sock, server_hostname=parts.hostname) as tls:
                return f"{tls.version()} handshake ok, certificate checked (no request sent)"
    return _timed(check)


def check_all(smtp_cfg: dict | None, origins: list[str], timeout: float = 15.0) -> dict:
    results = {}
    if smtp_cfg:
        results["mail server"] = check_smtp(smtp_cfg, timeout)
        if "imap_host" in smtp_cfg:
            results["mailbox (IMAP)"] = check_imap(smtp_cfg, timeout)
    for origin in origins:
        results[origin] = check_origin(origin, timeout)
    return results
