"""A remote worker whose coordinator has gone keeps waiting; only a wrong certificate is fatal.

Found on Matt's Mac: after the report completed, the coordinator shut down,
the Windows forwarder still accepted connections, and the worker's
reconnect ended in an SSLEOFError. That was treated like a pin failure and
crashed the worker. A closed handshake means nobody is there, not an impostor.
"""

import socket
import ssl
import threading
import warnings

import pytest

from bosun.client import CertificateRefused, pinned_socket
from bosun.tls import certificate
from bosun.worker import channel_failure


def listener(handler):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()

    def loop():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            handler(conn)
    threading.Thread(target=loop, daemon=True).start()
    return server


def test_a_forwarder_with_nothing_behind_it_is_retryable(tmp_path):
    """Accept the TCP connection, then close it: what the forwarder does once Bosun has exited."""
    server = listener(lambda conn: conn.close())
    _, _, pin = certificate(tmp_path / "tls")
    try:
        with pytest.raises(OSError) as exc:
            pinned_socket(f"127.0.0.1:{server.getsockname()[1]}", pin)
        assert not isinstance(exc.value, CertificateRefused)
        assert channel_failure(exc.value) == "retry"
    finally:
        server.close()


def test_another_certificate_is_fatal(tmp_path):
    cert, key, _ = certificate(tmp_path / "real")
    _, _, other_pin = certificate(tmp_path / "other")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)

    def serve(conn):
        try:
            context.wrap_socket(conn, server_side=True).close()
        except OSError:
            conn.close()
    server = listener(serve)
    try:
        with pytest.raises(CertificateRefused) as exc:
            pinned_socket(f"127.0.0.1:{server.getsockname()[1]}", other_pin)
        assert channel_failure(exc.value) == "fatal"
    finally:
        server.close()


def test_the_right_certificate_connects_without_deprecation_warnings(tmp_path):
    cert, key, pin = certificate(tmp_path / "real")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    held = []

    def serve(conn):
        try:
            held.append(context.wrap_socket(conn, server_side=True))
        except OSError:
            conn.close()
    server = listener(serve)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            pinned_socket(f"127.0.0.1:{server.getsockname()[1]}", pin).close()
    finally:
        server.close()


def test_failure_classes():
    assert channel_failure(ConnectionRefusedError()) == "retry"
    assert channel_failure(ssl.SSLEOFError()) == "retry"
    assert channel_failure(CertificateRefused("pin")) == "fatal"
    assert channel_failure(ValueError("bad bundle")) == "fatal"


def test_newer_cryptography_uses_the_utc_fields(tmp_path, monkeypatch):
    """WSL has cryptography 41; the Mac has a newer one that deprecates the naive date fields.
    A stand-in certificate whose old fields raise proves the new ones are used when present."""
    from datetime import UTC, datetime, timedelta
    from cryptography import x509

    real_load = x509.load_der_x509_certificate

    class Newer:
        def __init__(self, cert):
            # Read the real fields the way the installed cryptography wants: since 42 the naive
            # ones warn, which the test under it treats as a failure.
            if hasattr(cert, "not_valid_before_utc"):
                self.not_valid_before_utc = cert.not_valid_before_utc
                self.not_valid_after_utc = cert.not_valid_after_utc
            else:
                self.not_valid_before_utc = cert.not_valid_before.replace(tzinfo=UTC)
                self.not_valid_after_utc = cert.not_valid_after.replace(tzinfo=UTC)

        @property
        def not_valid_before(self):
            raise AssertionError("deprecated naive field used")

        not_valid_after = not_valid_before

    monkeypatch.setattr(x509, "load_der_x509_certificate", lambda der: Newer(real_load(der)))
    test_the_right_certificate_connects_without_deprecation_warnings(tmp_path)


def test_a_leftover_identity_says_what_to_do(tmp_path):
    """Matt's second Mac run: state from the first lab met a bundle for a new lab."""
    import json
    from bosun.worker import identity
    state = tmp_path / "state"
    state.mkdir()
    (state / "identity.json").write_text(json.dumps(
        {"address": "192.168.0.160:8743", "pin": "a" * 64, "peer": "mac-report_analyst_b",
         "code": None, "key": "", "pending": False}))
    with pytest.raises(ValueError) as exc:
        identity(state, {"address": "192.168.0.160:8743", "pin": "b" * 64,
                         "peer": "mac-report_analyst_b", "code": "pi_x"})
    assert f"rm -rf {state}" in str(exc.value) and "--state" in str(exc.value)
