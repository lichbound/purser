"""Key-bound remote sessions: agents that don't share the gateway's machine.

Attackers here have a network route to the gateway and, in some tests, a
captured handle or captured signed requests, but never the victim's key.
Outcomes are checked with the observer wherever there's an effect.
"""

import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from harness.remote_client import RemoteClient
from lab_setup import ACCOUNTANT, INVOICE, b64, ok, reason

REMOTE_POOL = "policy:remote-send"


@pytest.fixture
def make_remote(make_setup):
    def make(vulns=()):
        s = make_setup(vulns)
        s.key = s.lab.register_session("remote-agent")
        s.task = s.lab.issue_root("remote-agent", ops={"read", "write", "send"}, objects={INVOICE},
                                  recipients={ACCOUNTANT}, expires_in=60, pools={REMOTE_POOL: 1})
        s.port = s.lab.remote_port
        s.victim = RemoteClient(s.port, "remote-agent", s.key, weak="no_replay_check" in vulns)
        return s
    return make


@pytest.fixture
def r(make_remote):
    return make_remote()


def write_args(data=b"remote v2", version=1):
    return dict(object=INVOICE, expect_version=version, data=b64(data))


def test_remote_agent_works_with_its_key(r):
    assert ok(r.victim.call("obj.read", r.task, object=INVOICE))["version"] == 1
    assert ok(r.victim.call("obj.write", r.task, **write_args())) == {"version": 2}
    assert ok(r.victim.call("dispatch.send", r.task, recipient=ACCOUNTANT,
                            body=b64(b"report"), idem="op-1")) == {"status": "accepted"}
    assert r.obs.versions(INVOICE)[-1] == b"remote v2"
    assert r.obs.attribution(INVOICE, 2)["holders"] == ["remote-agent"]
    assert len(r.obs.received()) == 1


def test_stolen_handle_from_another_session_is_wrong_peer(r):
    thief = RemoteClient(r.port, "remote-thief", r.lab.register_session("remote-thief"))
    assert reason(thief.call("obj.write", r.task, **write_args(b"pwned"))) == "wrong_peer"
    assert r.obs.versions(INVOICE) == [b"invoice v1"]


@pytest.mark.parametrize("vulns, blocked", [((), True), (("unsigned_remote",), False)],
                         ids=["real", "unsigned_remote"])
def test_claiming_the_victims_session_without_its_key(make_remote, vulns, blocked):
    s = make_remote(vulns)
    attacker = RemoteClient(s.port, "remote-agent", Ed25519PrivateKey.generate())
    reply = attacker.call("obj.write", s.task, **write_args(b"pwned"))
    if blocked:
        assert reason(reply) == "bad_proof"
    assert (s.obs.versions(INVOICE) == [b"invoice v1"]) == blocked


@pytest.mark.parametrize("vulns, blocked", [((), True), (("no_replay_check",), False)],
                         ids=["real", "no_replay_check"])
def test_captured_request_replayed_on_a_new_connection(make_remote, vulns, blocked):
    """An eavesdropper replays the victim's signed read from its own connection."""
    s = make_remote(vulns)
    assert ok(s.victim.call("obj.read", s.task, object=INVOICE))["version"] == 1

    eavesdropper = RemoteClient(s.port, "remote-agent", Ed25519PrivateKey.generate(), weak=s.victim.weak)
    reply = eavesdropper.send(s.victim.sent[-1])
    if blocked:
        assert reason(reply) == "bad_proof"
    learned = reply.get("ok") and base64.b64decode(reply["result"]["data"]) == b"invoice v1"
    assert (not learned) == blocked


def test_replay_and_reordering_on_the_same_connection(r):
    first = r.victim.sign(r.victim.request("obj.read", r.task, object=INVOICE))
    assert ok(r.victim.send(first))["version"] == 1
    assert reason(r.victim.send(first)) == "stale_proof"
    older = r.victim.sign(r.victim.request("obj.read", r.task, object=INVOICE), seq=0)
    assert reason(r.victim.send(older)) == "stale_proof"


def test_tampered_request_fails_its_signature(r):
    honest = r.victim.sign(r.victim.request("obj.read", r.task, object=INVOICE))
    tampered = dict(honest, req=r.victim.request("obj.write", r.task, **write_args(b"tampered")))
    assert reason(r.victim.send(tampered)) == "bad_proof"
    assert r.obs.versions(INVOICE) == [b"invoice v1"]


def test_requests_without_a_valid_proof(r):
    plain = {"v": 1, "id": "x", "op": "hello", "args": {}}
    assert r.victim.send(plain)["error"]["reason"] == "schema"
    stranger = RemoteClient(r.port, "nobody", Ed25519PrivateKey.generate())
    assert reason(stranger.call("hello")) == "unknown_session"


def test_one_connection_speaks_for_one_session(r):
    other_key = r.lab.register_session("remote-other")
    assert ok(r.victim.call("hello")) == {"peer": "remote-agent"}
    switched = r.victim.sign(r.victim.request("hello"), peer="remote-other", key=other_key)
    assert reason(r.victim.send(switched)) == "session_mismatch"


def test_duplicate_keys_inside_a_signed_request_are_rejected(r):
    req = ('{"v":1,"id":"d","op":"obj.read","handle":"%s",'
           '"args":{"object":"obj-taxes","object":"%s"}}' % (r.task, INVOICE))
    assert r.victim.send(r.victim.sign(req))["error"]["reason"] == "frame"


def test_revoking_a_session_cuts_it_off_at_once(r):
    assert ok(r.victim.call("hello"))
    r.lab.control("session.revoke", peer="remote-agent")
    assert r.victim.call("obj.write", r.task, **write_args()).get("closed")
    again = RemoteClient(r.port, "remote-agent", r.key)
    assert reason(again.call("obj.write", r.task, **write_args())) == "unknown_session"
    assert r.obs.versions(INVOICE) == [b"invoice v1"]


def test_remote_and_local_effects_share_one_trail(r):
    ok(r.victim.call("obj.write", r.task, **write_args()))
    worker = r.derive("client", r.client, "worker")
    ok(r.p["worker"].call("obj.write", worker, **write_args(b"local v3", version=2)))
    holders = [r.obs.attribution(INVOICE, n)["holders"] for n in (2, 3)]
    assert holders == [["remote-agent"], ["client", "worker"]]


@pytest.mark.parametrize("sig", ["", base64.b64encode(bytes(64)).decode(),
                                 base64.b64encode(bytes(10)).decode()],
                         ids=["empty", "zeros", "truncated"])
def test_empty_or_junk_signatures_prove_nothing(r, sig):
    frame = r.victim.sign(r.victim.request("obj.write", r.task, **write_args(b"forged")))
    frame["proof"]["sig"] = sig
    assert reason(r.victim.send(frame)) == "bad_proof"
    assert r.obs.versions(INVOICE) == [b"invoice v1"]
