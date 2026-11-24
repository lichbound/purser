"""A person's devices across processes: restarts, a second device, a lost one, recovery.

The devices are the real helper (device/purser_person.py) with software
passkeys standing in for Touch ID, over pinned TLS to a gateway process
that is killed and restarted between steps.
"""

import base64
import sys
from pathlib import Path

import pytest

from harness.remote_client import RemoteClient
from harness.soft_passkey import SoftPasskey
from lab_setup import INVOICE, ok, reason

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "device"))
import purser_person  # noqa: E402

BOSS, ACCT = "boss@firm.example", "acct@firm.example"
WAIT = 72 * 3600
MAIL = {"to": [BOSS], "subject": "Invoice 4471", "body": "Summary attached."}


class Phone:
    """A person's device: the helper, driven the way its page drives it."""

    def __init__(self, s, code):
        self.s, self.passkey = s, SoftPasskey()
        self.helper = purser_person.Device()
        self.helper.post("/enrolled", {"credential_id": self.passkey.credential_id,
                                       "public_key": base64.b64encode(
                                           self.passkey.public_key_spki).decode()})
        self.helper.pair(f"127.0.0.1:{s.port}", code, s.cert_pem, "Matt", timeout=1)
        self.id = self.helper.state["device"]

    def reconnect(self):
        """After a restart the gateway listens on a new port."""
        self.helper.gateway.sock = None
        self.helper.state["gateway"] = f"127.0.0.1:{self.s.port}"

    def sign(self, challenge_b64url):
        c = base64.urlsafe_b64decode(challenge_b64url + "==")
        return SoftPasskey.to_wire(self.passkey.assert_(c))

    def act(self, action, target=""):
        status, c = self.helper.get("/action", {"action": action, "target": target})
        if status != 200:
            return c
        return self.helper.post("/act", {"nonce": c["nonce"], **self.sign(c["challenge"])})[1]

    def decide(self, aid, approve=True):
        self.helper.get("/approval", {"id": aid})
        _, c = self.helper.get("/challenge", {"id": aid, "approve": str(approve).lower()})
        return self.helper.post("/decide", {"id": aid, "approve": approve,
                                            **self.sign(c["challenge"])})[1]

    def devices(self):
        return self.helper.get("/devices", {})[1]

    def pending(self):
        return [p["approval"] for p in self.helper.get("/pending", {})[1]["pending"]]


@pytest.fixture
def home(make_setup):
    def make(vulns=()):
        s = make_setup(vulns, tls=True)
        s.port = s.lab.remote_port
        s.cert_pem = s.lab.tls_ca.read_text()
        s.matt = s.lab.issue_root("matt", ops={"read", "send", "derive"}, objects={INVOICE},
                                  recipients={BOSS, ACCT}, expires_in=30 * 24 * 3600,
                                  pools={"policy:matt": 10})
        s.mac = Phone(s, s.lab.control("pair.open", peer="matt")["code"])
        s.agent = ok(s.mac.helper.gateway.call(
            "handle.derive", s.mac.helper.gateway.handle, **{"for": "worker"}, ops=["send"],
            objects=[], recipients=[ACCT], expires_in=30 * 24 * 3600))["handle"]
        return s
    return make


def closed(sock) -> bool:
    sock.settimeout(5)
    try:
        return sock.recv(1) == b""
    except TimeoutError:  # still open, just quiet
        return False
    except (OSError, ConnectionError):
        return True


def restart(s):
    s.lab.crash_and_restart()
    s.port = s.lab.remote_port


def ask(s, body="Summary attached."):
    f = s.p["worker"].frame("approval.request", s.agent)
    f["args"] = {"op": "mail.send", "args": dict(MAIL, body=body)}
    return ok(s.p["worker"].send_frame(f))["approval"]


def send(s, aid, body="Summary attached.", idem="m-1"):
    return s.p["worker"].call("mail.send", s.agent, idem=idem, approval=aid, **dict(MAIL, body=body))


def test_a_paired_device_keeps_working_after_the_gateway_restarts(home):
    s = home()
    restart(s)
    s.mac.reconnect()
    aid = ask(s)
    assert s.mac.pending() == [aid]
    assert s.mac.decide(aid)["ok"]
    assert ok(send(s, aid))["status"] == "accepted"


def test_a_remote_agent_session_survives_a_restart(home):
    s = home()
    key = s.lab.register_session("remote-agent")
    restart(s)
    client = RemoteClient(s.port, "remote-agent", key, tls_ca=s.lab.tls_ca)
    assert ok(client.call("hello"))["peer"] == "remote-agent"


def test_a_device_adds_a_second_device_without_the_operator(home):
    s = home()
    r = s.mac.act("pair")
    assert r["ok"] and r["code"]
    phone = Phone(s, r["code"])
    waiting = {d["device"]: d for d in s.mac.devices()["devices"]}[phone.id]
    assert waiting["status"] == "pending" and waiting["fingerprint"]  # until Matt confirms it (D33-C1)
    assert s.mac.act("confirm_device", phone.id)["ok"]
    listed = {d["device"]: d for d in phone.devices()["devices"]}
    assert listed[phone.id]["added_by"] == s.mac.id and listed[phone.id]["current"]
    aid = ask(s)
    assert phone.decide(aid)["ok"]  # either device decides
    assert ok(send(s, aid))["status"] == "accepted"


def test_removing_a_lost_device_ends_it_everywhere(home):
    s = home()
    phone = Phone(s, s.mac.act("pair")["code"])
    assert s.mac.act("confirm_device", phone.id)["ok"]
    approved_by_phone = ask(s, "From the phone.")
    assert phone.decide(approved_by_phone)["ok"]
    pending = ask(s, "Still waiting.")

    open_connection = phone.helper.gateway.sock
    r = s.mac.act("revoke_device", phone.id)  # the phone was stolen
    assert r == {"ok": True, "message": f"Removed {phone.id}. Unused approvals it gave, now void: 1."}
    # Its open connection is closed, its session key no longer speaks for Matt,
    # and what it approved but hasn't been used is void.
    assert closed(open_connection)
    assert reason(phone.helper.gateway.call("device.list")) == "bad_proof"  # reconnecting
    assert reason(send(s, approved_by_phone, "From the phone.")) == "not_approved"
    # The Mac is untouched.
    assert s.mac.pending() == [pending]
    restart(s)  # and it stays that way
    s.mac.reconnect()
    thief = RemoteClient(s.port, "matt", phone.helper.gateway.key, tls_ca=s.lab.tls_ca)
    assert reason(thief.call("device.list")) == "bad_proof"
    assert s.mac.decide(pending)["ok"]


def test_the_operator_starts_a_recovery_and_the_mac_cancels_it(home):
    s = home()
    started = s.lab.control("pair.open", peer="matt")
    assert started["status"] == "waiting" and "code" not in started
    assert [r["recovery"] for r in s.mac.devices()["recoveries"]] == [started["recovery"]]
    assert s.mac.act("cancel_recovery", started["recovery"]) == {
        "ok": True, "message": "Recovery cancelled."}
    s.lab.control("clock.advance", seconds=WAIT)
    again = s.lab.control("pair.open", peer="matt")
    assert again["status"] == "waiting" and again["recovery"] != started["recovery"]


def test_recovery_enrolls_a_new_device_after_the_wait(home):
    s = home()
    rid = s.lab.control("pair.open", peer="matt")["recovery"]
    restart(s)  # the wait doesn't restart with the gateway
    s.lab.control("clock.advance", seconds=WAIT)
    ready = s.lab.control("pair.open", peer="matt")
    assert ready["status"] == "ready" and ready["recovery"] == rid
    new_mac = Phone(s, ready["code"])
    added = {d["device"]: d["added_by"] for d in new_mac.devices()["devices"]}
    assert added[new_mac.id] == f"recovery:{rid}"


def test_cancelling_closes_an_open_recovery_window(home):
    s = home()
    rid = s.lab.control("pair.open", peer="matt")["recovery"]
    s.lab.control("clock.advance", seconds=WAIT)
    code = s.lab.control("pair.open", peer="matt")["code"]
    s.mac.reconnect()
    assert s.mac.act("cancel_recovery", rid)["ok"]
    with pytest.raises(RuntimeError, match="no_pairing_window"):
        Phone(s, code)


@pytest.mark.parametrize("vulns, blocked", [((), True), (("no_recovery_wait",), False)],
                         ids=["real", "no_recovery_wait"])
def test_the_operator_cant_pair_a_new_device_at_once(home, vulns, blocked):
    s = home(vulns)
    r = s.lab.control("pair.open", peer="matt")
    assert ("code" not in r) == blocked
    if not blocked:
        intruder = Phone(s, r["code"])  # whoever holds the operator's channel
        aid = ask(s)
        assert intruder.decide(aid)["ok"]
