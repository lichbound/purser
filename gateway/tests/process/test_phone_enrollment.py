"""Adding a phone through a running service (D33-C1, step 48), end to end.

Matt's Mac runs the device helper, paired through the operator's first-key
window. Its signed `pair` action now gives a portal link and QR code. A phone
(a software passkey on the portal's origin) enrolls over HTTPS with that code,
waits as pending, and becomes usable only when the Mac confirms it. Outcomes
are read from the state database's journal and the portal's own answers.
"""

import base64
import json
import sqlite3

import pytest

from harness.portal_lab import ORIGIN, Browser
from harness.soft_passkey import SoftPasskey
from test_pairing import purser_person
from test_portal_service import with_portal
from test_root_requests_service import pair
from test_service import Running


def helper_act(device, passkey, action, target=""):
    """What the helper's page does for an action: show it, sign it with the passkey, send it."""
    status, c = device.get("/action", {"action": action, "target": target})
    assert status == 200, c
    challenge = base64.urlsafe_b64decode(c["challenge"] + "==")
    return device.post("/act", {"nonce": c["nonce"], **SoftPasskey.to_wire(passkey.assert_(challenge))})[1]


def journal(s):
    with sqlite3.connect(s.state / "broker.db") as db:
        return [json.loads(body) for (body,) in db.execute("SELECT body FROM journal ORDER BY seq")]


class Home:
    def __init__(self, tmp_path):
        self.state = tmp_path / "service"
        self.cafile = with_portal(self.state)
        self.running = []

    def start(self, vulns=()):
        s = Running(self.state, vulns).start()
        self.running.append(s)
        s.portal = Browser(s.ok("status")["portal"]["port"], self.cafile)
        return s

    def stop(self):
        for s in self.running:
            s.stop()


@pytest.fixture
def home(tmp_path):
    h = Home(tmp_path)
    yield h
    h.stop()


def phone():
    return SoftPasskey(rp_id="portal.test", origin=ORIGIN)


def open_window(mac, passkey):
    reply = helper_act(mac, passkey, "pair")
    assert "Valid 600 s." in reply["detail"]  # a person's own device's window (D33-C1)
    assert reply["ok"] and reply["link"].startswith(ORIGIN + "/#enroll="), reply
    assert reply["qr"] == purser_person.qr_matrix(reply["link"])
    return reply["link"].split("#enroll=", 1)[1]


def test_a_phone_is_added_and_confirmed(home):
    s = home.start()
    mac, mac_key = pair(s)
    code = open_window(mac, mac_key)
    p = phone()
    r = s.portal.enroll(p, code, label="Matt's iPhone")
    assert r.status == 200
    added = r.json()
    assert added["person"] == "matt" and added["status"] == "pending"
    # Pending: it signs nothing; the Mac sees the same fingerprint the phone shows.
    assert Browser(s.portal.port, home.cafile).sign_in(p).status == 401
    [entry] = [e for e in journal(s) if e["kind"] == "person_key" and e.get("event") == "pending"]
    assert entry["device"] == added["device"] and entry["fingerprint"] == added["fingerprint"]
    listed = {d["device"]: d for d in mac.get("/devices", {})[1]["devices"]}[added["device"]]
    assert listed["fingerprint"] == added["fingerprint"] and listed["label"] == "Matt's iPhone"
    # The code was used up.
    assert s.portal.enroll(phone(), code).json() == {"error": "code"}
    # Confirmed on the Mac, the phone signs in.
    done = helper_act(mac, mac_key, "confirm_device", added["device"])
    assert done["ok"], done
    tab = Browser(s.portal.port, home.cafile)
    assert tab.sign_in(p).status == 200
    assert tab.get("/api/me").json()["device"] == added["device"]
    assert any(e["kind"] == "person_action" and e["action"] == "confirm_device"
               and e["target"] == added["device"] for e in journal(s))


@pytest.mark.parametrize("vulns", [(), ("enroll_without_existing_device",)],
                         ids=["real", "enroll_without_existing_device"])
def test_without_confirmation_a_phone_signs_nothing(home, vulns):
    s = home.start(vulns)
    mac, mac_key = pair(s)
    p = phone()
    assert s.portal.enroll(p, open_window(mac, mac_key)).status == 200
    assert (Browser(s.portal.port, home.cafile).sign_in(p).status == 200) == bool(vulns)


@pytest.mark.parametrize("vulns", [(), ("enroll_code_reuse",)], ids=["real", "enroll_code_reuse"])
def test_a_code_works_once(home, vulns):
    s = home.start(vulns)
    mac, mac_key = pair(s)
    code = open_window(mac, mac_key)
    assert s.portal.enroll(phone(), code).status == 200
    assert (s.portal.enroll(phone(), code).status == 200) == bool(vulns)


def test_a_restart_discards_an_unconfirmed_phone(home):
    s = home.start()
    mac, mac_key = pair(s)
    p = phone()
    did = s.portal.enroll(p, open_window(mac, mac_key)).json()["device"]
    s.stop()
    s2 = home.start()
    assert any(e["kind"] == "person_key" and e.get("event") == "discarded" and e["device"] == did
               for e in journal(s2))
    assert Browser(s2.portal.port, home.cafile).sign_in(p).status == 401
    with sqlite3.connect(s2.state / "broker.db") as db:
        assert db.execute("SELECT status FROM devices WHERE device = ?", (did,)).fetchone() == ("discarded",)


def test_a_wire_pairing_under_a_devices_window_waits_too(home):
    """The same code can't skip confirmation by pairing a helper over the wire instead."""
    s = home.start()
    mac, mac_key = pair(s)
    code = open_window(mac, mac_key)
    other = purser_person.Device()
    key = SoftPasskey()
    other.post("/enrolled", {"credential_id": key.credential_id,
                             "public_key": base64.b64encode(key.public_key_spki).decode()})
    state = other.pair(s.gateway, code, (s.state / "tls/cert.pem").read_text(), "Matt", timeout=1)
    did = state["device"]
    listed = {d["device"]: d for d in mac.get("/devices", {})[1]["devices"]}[did]
    assert listed["status"] == "pending" and state["status"] == "pending" and state["handles"] == []
    reply = other.gateway.call("device.list")
    assert not reply.get("ok")  # its session key doesn't speak for Matt yet
    assert helper_act(mac, mac_key, "confirm_device", did)["ok"]
    other.gateway.sock = None
    assert other.gateway.call("device.list")["ok"]


def test_the_operators_window_stays_short(home):
    s = home.start()
    window = s.ok("pair.open", peer="newcomer", seconds=100000)
    assert window["expires_in"] == 300 and window["portal"] == ORIGIN
