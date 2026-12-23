"""A person's first device in the portal (D35(3), step 55), through a running service.

The operator runs `purser-admin person add` as a separate process. It prints a
portal link; a phone (a software passkey on the portal's origin) opens it and
makes its passkey; the key waits until the operator compares the fingerprint the
phone shows and answers yes. Then the phone adds the next device from the
portal itself, and the checklist shows the person's own setup. Outcomes are read
from the state database and the portal's own answers.
"""

import base64
import hashlib
import json
import re
import sqlite3
import subprocess
import sys

import pytest

from harness.portal_lab import ORIGIN, Browser, b64url, unb64url
from harness.soft_passkey import SoftPasskey
from purser.qr import qr_matrix, terminal
from test_phone_enrollment import Home, journal, phone
from test_service import GATEWAY


@pytest.fixture
def home(tmp_path):
    h = Home(tmp_path)
    yield h
    h.stop()


def shows(passkey) -> str:
    """The fingerprint the phone's page shows for its new passkey."""
    digest = hashlib.sha256(passkey.public_key_spki).hexdigest()[:16].upper()
    return " ".join(digest[i:i + 4] for i in range(0, 16, 4))


class PersonAdd:
    """`purser-admin person add NAME --json`, running; its prompts are read from stderr."""

    def __init__(self, s, person="matt"):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "purser.admin", "--state", str(s.state), "person", "add", person,
             "--json", "--poll", "0.2"], cwd=GATEWAY, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        self.said = []
        self.link = None
        self.qr = []

    def read_until(self, marker: str) -> str:
        while True:
            line = self.proc.stderr.readline()
            if not line:
                raise AssertionError(f"ended before {marker!r}: {''.join(self.said)}")
            self.said.append(line)
            if marker in line:
                return line

    def opened(self) -> str:
        text = []
        while True:
            line = self.read_until("")
            if "Waiting for the passkey" in line:
                break
            text.append(line)
        self.link = next(m.group(0) for line in text if (m := re.search(r"https://\S+#enroll=\S+", line)))
        self.qr = [line.rstrip("\n") for line in text if line.strip() and set(line.strip()) <= set("█▄▀ ")]
        return self.link.split("#enroll=", 1)[1]

    def asked(self) -> str:
        """The fingerprint the operator is asked to compare."""
        line = self.read_until("must be exactly:")
        return line.split("must be exactly:", 1)[1].strip()

    def answer(self, text: str):
        out, err = self.proc.communicate(text + "\n", timeout=30)
        self.said.append(err)
        return self.proc.returncode, (json.loads(out) if out.strip() else None)


def admin(s, *args):
    out = subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(s.state), *args],
                         cwd=GATEWAY, capture_output=True, text=True, timeout=60)
    return out.returncode, out.stdout, out.stderr


def devices_db(s):
    with sqlite3.connect(s.state / "broker.db") as db:
        return dict(db.execute("SELECT device, status FROM devices"))


# ---- person add: the operator's yes to the fingerprint enrolls the first key ---------------

def test_person_add_enrolls_a_first_key_only_on_the_operators_yes(home):
    s = home.start()
    run = PersonAdd(s)
    code = run.opened()
    assert run.link == f"{ORIGIN}/#enroll={code}"
    assert any("for 15 minutes" in line for line in run.said)  # D36(3)
    assert "\n".join(run.qr) == terminal(qr_matrix(run.link))  # the terminal QR is the link's
    p = phone()
    r = s.portal.enroll(p, code, label="Matt's iPhone")
    assert r.status == 200, r.body
    added = r.json()
    assert added["status"] == "pending" and added["confirm_by"] == "operator"
    assert added["fingerprint"] == shows(p)
    assert Browser(s.portal.port, home.cafile).sign_in(p).status == 401  # waits for the operator
    assert run.asked() == shows(p)  # the terminal shows what the phone shows
    code_, result = run.answer("y")
    assert code_ == 0 and result == {"person": "matt", "device": added["device"], "status": "active"}
    tab = Browser(s.portal.port, home.cafile)
    assert tab.sign_in(p).status == 200 and tab.get("/api/me").json()["device"] == added["device"]
    [entry] = [e for e in journal(s) if e["kind"] == "person_key" and e.get("confirmed_by") == "operator"]
    assert entry["device"] == added["device"] and entry["fingerprint"] == shows(p)


def test_only_the_portal_link_lasts_longer(home):
    s = home.start()
    assert s.ok("person.add", person="matt")["expires_in"] == 900
    for asked in ({}, {"seconds": 900}):  # the helper's code enrolls at once: still short
        assert s.ok("pair.open", peer="matt", **asked)["expires_in"] == 300


def test_no_means_the_key_never_becomes_active_and_person_add_can_run_again(home):
    s = home.start()
    run = PersonAdd(s)
    p = phone()
    assert s.portal.enroll(p, run.opened()).status == 200
    run.asked()
    code, result = run.answer("n")
    assert code == 1 and result["status"] == "not_confirmed"
    assert Browser(s.portal.port, home.cafile).sign_in(p).status == 401
    assert set(devices_db(s).values()) == {"discarded"}  # no later yes can confirm it
    # A key never confirmed is no key: this is still a first key, not a recovery.
    again = PersonAdd(s)
    p2 = phone()
    assert s.portal.enroll(p2, again.opened()).status == 200
    assert again.asked() == shows(p2)
    assert again.answer("yes")[0] == 0
    assert Browser(s.portal.port, home.cafile).sign_in(p2).status == 200
    assert Browser(s.portal.port, home.cafile).sign_in(p).status == 401


@pytest.mark.parametrize("vulns", [(), ("first_key_unconfirmed",)], ids=["real", "first_key_unconfirmed"])
def test_a_first_key_made_in_the_portal_waits_for_the_operator(home, vulns):
    s = home.start(vulns)
    window = s.ok("person.add", person="matt")
    p = phone()
    assert s.portal.enroll(p, window["code"]).status == 200
    assert (Browser(s.portal.port, home.cafile).sign_in(p).status == 200) == bool(vulns)


@pytest.mark.parametrize("vulns", [(), ("first_key_any_fingerprint",)], ids=["real", "first_key_any_fingerprint"])
def test_confirming_needs_the_fingerprint_the_phone_shows(home, vulns):
    s = home.start(vulns)
    window = s.ok("person.add", person="matt")
    p = phone()
    did = s.portal.enroll(p, window["code"]).json()["device"]
    code, out, err = admin(s, "person", "confirm", "matt", did, "0000 0000 0000 0000")
    assert (code == 0) == bool(vulns), err
    assert (Browser(s.portal.port, home.cafile).sign_in(p).status == 200) == bool(vulns)
    if not vulns:
        assert "fingerprint_mismatch" in err
        listed = json.loads(admin(s, "person", "pending", "matt")[1])["pending"]
        assert [k["fingerprint"] for k in listed] == [shows(p)]
        code, out, err = admin(s, "person", "confirm", "matt", did, *shows(p).lower().split())
        assert code == 0, err
        assert Browser(s.portal.port, home.cafile).sign_in(p).status == 200


def test_person_add_offers_only_a_key_made_with_its_own_link(home):
    """A key still pending from an earlier link is never what the operator is asked about."""
    s = home.start()
    stale = phone()
    assert s.portal.enroll(stale, s.ok("person.add", person="matt")["code"]).status == 200
    run = PersonAdd(s)
    fresh = phone()
    assert s.portal.enroll(fresh, run.opened()).status == 200
    assert run.asked() == shows(fresh)
    assert run.answer("y")[0] == 0
    assert Browser(s.portal.port, home.cafile).sign_in(stale).status == 401


def test_person_add_refuses_someone_enrolled_and_starts_no_recovery(home):
    s = home.start()
    p = phone()
    window = s.ok("person.add", person="matt")
    did = s.portal.enroll(p, window["code"]).json()["device"]
    s.ok("person.confirm", person="matt", device=did, fingerprint=shows(p))
    code, out, err = admin(s, "person", "add", "matt")
    assert code == 1 and "already_enrolled" in err and "enroll=" not in out
    with sqlite3.connect(s.state / "broker.db") as db:
        assert db.execute("SELECT COUNT(*) FROM recoveries").fetchone() == (0,)
    assert not any(e["kind"] == "recovery" for e in journal(s))


def test_a_person_add_code_is_for_the_portal_only(home):
    """The helper's pairing frame would enroll at once; a `person add` code can't be used there."""
    from test_pairing import purser_person
    s = home.start()
    window = s.ok("person.add", person="matt")
    device, key = purser_person.Device(), SoftPasskey()
    device.post("/enrolled", {"credential_id": key.credential_id,
                              "public_key": base64.b64encode(key.public_key_spki).decode()})
    with pytest.raises(RuntimeError, match="wrong_code"):
        device.pair(s.gateway, window["code"], (s.state / "tls/cert.pem").read_text(), "Matt", timeout=1)
    assert devices_db(s) == {}
    assert s.portal.enroll(phone(), window["code"]).status == 200  # still good in the portal


def test_person_add_needs_a_portal(tmp_path):
    from test_root_requests_service import configured
    from test_service import Running
    state = tmp_path / "service"
    configured(state)
    s = Running(state).start()
    try:
        assert s.op("person.add", person="matt")["error"]["reason"] == "no_portal"
    finally:
        s.stop()


# ---- adding the next device from the portal (D33-C1) ---------------------------------------

def first_device(home, s):
    p = phone()
    window = s.ok("person.add", person="matt")
    did = s.portal.enroll(p, window["code"]).json()["device"]
    s.ok("person.confirm", person="matt", device=did, fingerprint=shows(p))
    tab = Browser(s.portal.port, home.cafile)
    assert tab.sign_in(p).status == 200
    return tab, p, did


def act(tab, passkey, action, target=""):
    begin = tab.post("/api/action/begin", {"action": action, "target": target})
    assert begin.status == 200, begin.body
    c = begin.json()
    proof = passkey.assert_(unb64url(c["challenge"]))
    return begin.json(), tab.post("/api/action/finish", {"nonce": c["nonce"], **{k: b64url(v) for k, v in proof.items()}})


def test_add_a_device_from_the_portal(home):
    s = home.start()
    tab, p, _ = first_device(home, s)
    begin, finish = act(tab, p, "pair")
    assert "code" not in begin  # nothing opens before the passkey signs
    assert finish.status == 200, finish.body
    w = finish.json()
    assert w["link"] == f"{ORIGIN}/#enroll={w['code']}" and w["qr"] == qr_matrix(w["link"])
    assert w["expires_in"] == 600 and w["certificate_sha256"]
    tablet = phone()
    added = s.portal.enroll(tablet, w["code"], label="iPad").json()
    assert added["status"] == "pending" and added["confirm_by"] == "you"
    assert Browser(s.portal.port, home.cafile).sign_in(tablet).status == 401
    assert act(tab, p, "confirm_device", added["device"])[1].status == 200
    assert Browser(s.portal.port, home.cafile).sign_in(tablet).status == 200


@pytest.mark.parametrize("vulns", [(), ("portal_pair_unsigned",)], ids=["real", "portal_pair_unsigned"])
def test_a_session_alone_opens_no_window(home, vulns):
    s = home.start(vulns)
    tab, _, _ = first_device(home, s)
    begin = tab.post("/api/action/begin", {"action": "pair", "target": ""}).json()
    assert ("code" in begin) == bool(vulns)
    if vulns:
        assert s.portal.enroll(phone(), begin["code"]).status == 200


# ---- getting started: the person's own checklist -------------------------------------------

def test_the_checklist_shows_the_persons_own_setup(home):
    s = home.start()
    tab, p, _ = first_device(home, s)
    items = {i["item"]: i for i in tab.get("/api/start").json()["items"]}
    assert items["devices"] == {"item": "devices", "done": False, "active": 1, "pending": 0}
    assert items["envelope"]["done"] and items["envelope"]["recipients"] == ["friend@example.test"]
    assert items["notices"]["done"] is False and items["accounts"] == {"item": "accounts", "done": True, "waiting": 0}
    assert items["agent"] == {"item": "agent", "done": False, "available": True}  # step 56
    w = act(tab, p, "pair")[1].json()
    second = phone()
    did = s.portal.enroll(second, w["code"]).json()["device"]
    assert {i["item"]: i for i in tab.get("/api/start").json()["items"]}["devices"]["pending"] == 1
    act(tab, p, "confirm_device", did)
    assert {i["item"]: i for i in tab.get("/api/start").json()["items"]}["devices"]["done"] is True


@pytest.mark.parametrize("vulns", [(), ("portal_other_persons_view",)], ids=["real", "portal_other_persons_view"])
def test_the_checklist_never_shows_another_persons(home, vulns):
    s = home.start(vulns)
    tab, _, _ = first_device(home, s)
    window = s.ok("person.add", person="ann")
    ann = phone()
    did = s.portal.enroll(ann, window["code"]).json()["device"]
    s.ok("person.confirm", person="ann", device=did, fingerprint=shows(ann))
    seen = tab.get("/api/start?person=ann").json()
    assert (seen["person"] == "ann") == bool(vulns)
