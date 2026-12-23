"""The gateway takes connections from private networks only (D36(8), step 63), over real sockets.

Each run has its own network namespace (`unshare`), where the loopback interface also
holds a public address, a Tailscale one and a VPN one. A client binds each as its source
and tries both listeners. What counts is what the client gets: a TLS certificate, or a
closed connection.
"""

import json
import shutil
import subprocess
import sys
import textwrap

import pytest

from harness.portal_lab import ORIGIN, make_cert
from test_service import GATEWAY, purser_command

PUBLIC, TAILSCALE, VPN = "203.0.113.5", "100.101.102.103", "198.51.100.7"
NAMESPACE = ["unshare", "--user", "--map-root-user", "--net"]

INSIDE = textwrap.dedent("""
    import fcntl, json, socket, ssl, struct, subprocess, sys, time
    command, state, addresses = json.loads(sys.argv[1])

    def ioctl(name, request, tail):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            fcntl.ioctl(s, request, struct.pack("16s", name.encode()) + tail)

    def give(name, address):
        ioctl(name, 0x8916, struct.pack("HH4s8x", socket.AF_INET, 0, socket.inet_aton(address)))  # SIOCSIFADDR
        ioctl(name, 0x8914, struct.pack("H14x", 0x49))  # SIOCSIFFLAGS: up, loopback, running

    give("lo", "127.0.0.1")
    for i, address in enumerate(addresses):
        give(f"lo:{i + 1}", address)

    def handshake(source, port):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        try:
            with socket.create_connection((source, port), 5, source_address=(source, 0)) as raw:
                with context.wrap_socket(raw) as tls:
                    return bool(tls.getpeercert(binary_form=True))
        except OSError:
            return False

    service = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    try:
        for line in service.stdout:
            if line.startswith("purser service: state "):
                break
        got = {a: [handshake(a, 8753), handshake(a, 8755)] for a in ["127.0.0.1", *addresses]}
        status = subprocess.run([sys.executable, "-m", "purser.admin", "--state", state, "status"],
                                capture_output=True, text=True)
        print(json.dumps({"got": got, "status": json.loads(status.stdout)}))
    finally:
        service.terminate()
        service.wait(20)
""")


def namespaces_work() -> bool:
    return shutil.which("unshare") is not None and subprocess.run(
        [*NAMESPACE, "true"], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not namespaces_work(), reason="needs unprivileged network namespaces")


def reached(tmp_path, vulns=(), **settings):
    state = tmp_path / "service"
    state.mkdir(mode=0o700)
    cert, key = make_cert(tmp_path / "tls")
    config = state / "service.json"
    config.write_text(json.dumps({"locker": "file", "remote_host": "0.0.0.0", "remote_port": 8753,
                                  "settle_seconds": 0, "health_seconds": 0,
                                  "portal": {"origin": ORIGIN, "cert": str(cert), "key": str(key),
                                             "listen": "0.0.0.0", "port": 8755}, **settings}))
    config.chmod(0o600)
    spec = json.dumps([[*purser_command("purser.service", vulns), "--state", str(state)], str(state),
                       [PUBLIC, TAILSCALE, VPN]])
    out = subprocess.run([*NAMESPACE, sys.executable, "-c", INSIDE, spec], cwd=GATEWAY, capture_output=True,
                         text=True, timeout=90)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.splitlines()[-1])


def test_a_public_source_is_closed_before_the_handshake(tmp_path):
    r = reached(tmp_path)
    assert r["got"] == {"127.0.0.1": [True, True], TAILSCALE: [True, True],
                        PUBLIC: [False, False], VPN: [False, False]}
    assert r["status"]["refused_sources"] == 4 and r["status"]["refused_connections"] == 0


def test_a_named_vpn_network_is_let_in_and_nothing_else(tmp_path):
    r = reached(tmp_path, networks=["198.51.100.0/24"])
    assert r["got"][VPN] == [True, True] and r["got"][PUBLIC] == [False, False]


def test_vulnerable_any_network_reaches_both_listeners(tmp_path):
    r = reached(tmp_path, vulns=("any_network",))
    assert r["got"][PUBLIC] == [True, True]
