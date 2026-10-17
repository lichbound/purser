"""Real TLS attacks against a separate coordinator-channel process."""

import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from bosun.channel import Frames, channel_identity, channel_message, connect_channel, read_bundle, secret_file
from bosun.client import WireClient, encode, pinned_socket, receive, transmit
from bosun.recovery import RecoveryRequired


@pytest.fixture
def channel_lab(tmp_path):
    opened = []

    def start(vuln=""):
        control, child = socket.socketpair()
        control.settimeout(15)
        directory = tmp_path / f"server-{len(opened)}"
        root = Path(__file__).resolve().parents[1]
        process = subprocess.Popen(
            [sys.executable, str(Path(__file__).with_name("channel_server_actor.py")), "--fd", str(child.fileno()),
             "--directory", str(directory), "--vuln", vuln], pass_fds=(child.fileno(),),
            cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            env={**os.environ, "PYTHONPATH": str(root)})
        child.close()
        opened.append((process, control))
        hello = receive(control)
        bundle = {"channel_address": f"127.0.0.1:{hello['port']}", "channel_pin": hello["pin"], "peer": "remote"}

        def command(op, **args):
            transmit(control, {"op": op, **args})
            return receive(control)

        token = command("prepare", peer="remote")["token"]
        return bundle, token, command

    yield start
    for process, control in opened:
        if process.poll() is None:
            transmit(control, {"op": "stop"})
        control.close()
        try:
            _, error = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.terminate()
            _, error = process.communicate(timeout=5)
        assert process.returncode == 0, error.decode()


def proof(key, challenge, peer="remote", token=None):
    value = {"peer": peer, "challenge": challenge, "signature": encode(key.sign(channel_message(challenge, peer)))}
    if token is not None:
        value.update(token=token, public=encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)))
    return value


def authenticate(bundle, key, token=None, replace=None):
    conn = pinned_socket(bundle["channel_address"], bundle["channel_pin"])
    challenge = receive(conn)["challenge"]
    value = proof(key, challenge, token=token) if replace is None else replace
    transmit(conn, value)
    reply = receive(conn)
    conn.close()
    return reply, value


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_channel_token_is_single_use(channel_lab, vulnerable):
    bundle, token, command = channel_lab("channel_token" if vulnerable else "")
    key = Ed25519PrivateKey.generate()
    assert "authenticated" in authenticate(bundle, key, token)[0]
    reply, _ = authenticate(bundle, key, token)
    assert ("authenticated" in reply) is vulnerable
    assert command("state")["workers"][0][1] == 1


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_channel_wrong_token(channel_lab, vulnerable):
    bundle, _, _ = channel_lab("channel_token" if vulnerable else "")
    reply, _ = authenticate(bundle, Ed25519PrivateKey.generate(), "not-the-secret")
    assert ("authenticated" in reply) is vulnerable


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_channel_expired_token(channel_lab, vulnerable):
    bundle, token, command = channel_lab("channel_expiry" if vulnerable else "")
    command("expire", peer="remote")
    reply, _ = authenticate(bundle, Ed25519PrivateKey.generate(), token)
    assert ("authenticated" in reply) is vulnerable


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_channel_challenge_replay(channel_lab, vulnerable):
    bundle, token, _ = channel_lab("channel_challenge" if vulnerable else "")
    key = Ed25519PrivateKey.generate()
    authenticate(bundle, key, token)
    reply, captured = authenticate(bundle, key)
    assert "authenticated" in reply
    reply, _ = authenticate(bundle, key, replace=captured)
    assert ("authenticated" in reply) is vulnerable


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_channel_wrong_signing_key(channel_lab, vulnerable):
    bundle, token, _ = channel_lab("channel_signature" if vulnerable else "")
    authenticate(bundle, Ed25519PrivateKey.generate(), token)
    reply, _ = authenticate(bundle, Ed25519PrivateKey.generate())
    assert ("authenticated" in reply) is vulnerable


def test_bosun_channel_wrong_pin_sends_no_token(channel_lab):
    bundle, token, command = channel_lab()
    with pytest.raises(ssl.SSLError):
        connect_channel({**bundle, "channel_pin": "0" * 64}, Ed25519PrivateKey.generate(), token)
    assert command("state")["workers"][0][1] == 0


@pytest.mark.parametrize("vulnerable", [False, True])
@pytest.mark.parametrize("seq", [1, 3])
def test_bosun_channel_message_sequence(channel_lab, vulnerable, seq):
    bundle, token, command = channel_lab("channel_sequence" if vulnerable else "")
    frames = connect_channel(bundle, Ed25519PrivateKey.generate(), token)
    try:
        assert frames.sock.gettimeout() == 20
        frames.send({"id": "first"})
        assert command("frame", peer="remote")["message"]["id"] == "first"
        transmit(frames.sock, {"seq": seq, "message": {"id": "replay"}})
        result = command("frame", peer="remote")
        assert ("message" in result) is vulnerable
    finally:
        frames.close()


def test_bosun_channel_key_survives_coordinator_restart(channel_lab):
    bundle, token, command = channel_lab()
    key = Ed25519PrivateKey.generate()
    authenticate(bundle, key, token)
    port = command("restart")["port"]
    bundle["channel_address"] = f"127.0.0.1:{port}"
    assert "authenticated" in authenticate(bundle, key)[0]
    assert "error" in authenticate(bundle, key, token)[0]


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_bundle_permissions(tmp_path, vulnerable):
    path = tmp_path / "bundle.json"
    secret_file(path, {"secret": "test"})
    assert path.stat().st_mode & 0o777 == 0o600
    path.chmod(0o644)
    if vulnerable:
        assert read_bundle(path, vulnerabilities=["bundle_mode"])["secret"] == "test"
    else:
        with pytest.raises(RecoveryRequired, match="0600"):
            read_bundle(path)


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_channel_key_is_separate(tmp_path, vulnerable):
    key = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    client = WireClient("127.0.0.1:1", "0" * 64, "remote", key)
    secret_file(tmp_path / "channel-key.json", {"key": encode(key)})
    if vulnerable:
        assert channel_identity(tmp_path, client, vulnerabilities=["channel_key_separation"])
    else:
        with pytest.raises(RecoveryRequired, match="differ"):
            channel_identity(tmp_path, client)
