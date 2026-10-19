"""The service's operator socket admits only its own user (D28), checked without a second account."""

import os
import socket

import pytest

from purser import service


@pytest.mark.parametrize("vulns", [set(), {"open_operator_socket"}], ids=["real", "open_operator_socket"])
def test_another_user_gets_nothing(monkeypatch, vulns):
    s = service.Service.__new__(service.Service)  # just the check, no gateway
    s.vulns = vulns
    a, b = socket.socketpair(socket.AF_UNIX)
    try:
        assert s._same_user(a)  # the peer is this process: the same user
        real = os.getuid()
        monkeypatch.setattr(service.os, "getuid", lambda: real + 1)  # as if the service ran as another
        assert s._same_user(a) is bool(vulns)
    finally:
        a.close()
        b.close()
