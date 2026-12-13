"""`purser-admin envelope change` on a running service (W12(a), D35-C7, step 61).

Moving an agent to another endpoint (another Gemini model, say) without a hand edit: the
operator changes the person's envelope while the service runs, the old endpoint is refused
at its next use, and the new one is reachable only under a root the person approves. The
web service's own log and service.json on disk are the evidence, not the gateway's word.
"""
import json
import subprocess
import sys

import pytest

from test_root_requests_service import configured, ok, pair
from test_pairing import decide_on_device
from test_service import GATEWAY, Running, Client, Denied, WebService, enroll

OLD, NEW = "/v1/models/old:generate", "/v1/models/new:generate"


def endpoint(api, path):
    return f"POST {api.origin}{path}"


def admin(state, *argv):
    return subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(state), *argv],
                          cwd=GATEWAY, capture_output=True, text=True, timeout=60)


class Setup:
    """A signed service whose person `matt` may reach OLD at the web service."""

    def __init__(self, tmp_path, vulns=()):
        self.api = WebService()
        self.state = tmp_path / "service"
        configured(self.state)
        caps = json.loads((self.state / "service.json").read_text())
        caps["root_request_caps"]["envelopes"]["matt"]["endpoints"] = [endpoint(self.api, OLD)]
        (self.state / "service.json").write_text(json.dumps(caps))
        self.vulns = list(vulns)
        self.s = Running(self.state, self.vulns).start()
        self.device, self.passkey = pair(self.s)
        account = self.s.ok("account.add", name="matt/api", kind="http", config={"origin": self.api.origin},
                            credential="Bearer synthetic-step61", header="Authorization")
        assert decide_on_device(self.device, self.passkey, account["request"])["ok"]

    def agent_for(self, path, name):
        """The person signs a root for one endpoint and invites an agent under it."""
        scope = {"ops": ["http", "derive"], "endpoints": [endpoint(self.api, path)], "accounts": ["matt/api"],
                 "budget": 3, "expires_in": 600}
        reply = self.device.gateway.call("root.request", person="matt", scope=scope, idem=f"root-{name}")
        if not reply["ok"]:
            return reply
        assert decide_on_device(self.device, self.passkey, ok(reply)["request"])["ok"]
        # Asked fresh: the helper's cached handles date from pairing (W12(e)).
        [root] = [g for g in ok(self.device.gateway.call("root.mine"))["grants"]
                  if g.get("endpoints") == scope["endpoints"]]
        invite = ok(self.device.gateway.call("agent.invite", root["handle"], name=name, ops=["http"],
                                             endpoints=scope["endpoints"], accounts=["matt/api"], expires_in=500))
        identity = enroll(self.s.gateway, code=invite["code"], fingerprint=self.s.ok("status")["certificate_sha256"])
        return identity

    def call(self, identity, path, idem):
        identity.address = self.s.gateway
        with Client.remote(identity) as c:
            return c.http("POST", self.api.origin + path, idem=idem, body=b"{}")

    def arrived(self):
        return [e["path"] for e in self.api.log]

    def config(self):
        return json.loads((self.state / "service.json").read_text())

    def restart(self):
        self.s.stop()
        self.s = Running(self.state, self.vulns).start()
        self.device.state["gateway"] = self.s.gateway

    def close(self):
        self.s.stop()
        self.api.close()


@pytest.fixture
def setup(tmp_path):
    made = []

    def make(vulns=()):
        made.append(Setup(tmp_path, vulns))
        return made[-1]
    yield make
    for each in made:
        each.close()


def swap(s, api):
    return s.op("envelope.change", person="matt", add={"endpoints": [endpoint(api, NEW)]},
                remove={"endpoints": [endpoint(api, OLD)]})


def test_the_endpoint_changes_on_a_running_service_and_the_person_approves_the_new_one(setup):
    t = setup()
    old_agent = t.agent_for(OLD, "old61")
    assert t.call(old_agent, OLD, "a1").succeeded
    # Before the change, nothing can name NEW: it is outside the envelope.
    assert t.device.gateway.call("root.request", person="matt", idem="early", scope={
        "ops": ["http"], "endpoints": [endpoint(t.api, NEW)], "accounts": ["matt/api"],
        "budget": 1, "expires_in": 60})["ok"] is False

    changed = ok(swap(t.s, t.api))
    assert changed["envelope"]["endpoints"] == [endpoint(t.api, NEW)]
    assert changed["removed"] == {"endpoints": [endpoint(t.api, OLD)]}
    # Saved: service.json holds the new envelope, and the file before it is kept.
    assert t.config()["root_request_caps"]["envelopes"]["matt"]["endpoints"] == [endpoint(t.api, NEW)]
    previous = json.loads((t.state / "service.json.prev").read_text())
    assert previous["root_request_caps"]["envelopes"]["matt"]["endpoints"] == [endpoint(t.api, OLD)]
    assert (t.state / "service.json").stat().st_mode & 0o077 == 0
    # Live, with no restart: the old root's next call is refused and never arrives.
    with pytest.raises(Denied, match="out_of_scope"):
        t.call(old_agent, OLD, "a2")
    assert t.arrived() == [OLD]
    # The old root's own bounds didn't widen: it can't reach NEW either.
    with pytest.raises(Denied, match="out_of_scope"):
        t.call(old_agent, NEW, "a3")
    assert t.arrived() == [OLD]
    # `check` names the root that still asks for the old endpoint.
    roots = [i for i in t.s.ok("check")["checks"] if i["check"] == "roots and envelopes"]
    assert roots[0]["status"] == "warn" and "(matt)" in roots[0]["detail"]

    # NEW is reachable only once the person approves a root naming it.
    new_agent = t.agent_for(NEW, "new61")
    assert t.call(new_agent, NEW, "b1").succeeded
    assert t.arrived() == [OLD, NEW]
    journal = t.s.ok("view.journal", after=0, limit=500)["entries"]
    [entry] = [e for e in journal if e.get("action") == "envelope.change"]
    assert entry["person"] == "matt" and entry["added"] == {"endpoints": [endpoint(t.api, NEW)]}

    # A restart keeps the change.
    t.restart()
    assert t.s.ok("envelope.show", person="matt")["envelope"]["endpoints"] == [endpoint(t.api, NEW)]
    assert t.call(new_agent, NEW, "b2").succeeded
    with pytest.raises(Denied, match="out_of_scope"):
        t.call(old_agent, OLD, "a4")
    assert t.arrived() == [OLD, NEW, NEW]


@pytest.mark.parametrize("vulnerable", [False, True])
def test_the_change_is_live_without_a_restart(setup, vulnerable):
    t = setup(["envelope_change_not_live"] if vulnerable else [])
    old_agent = t.agent_for(OLD, "live61")
    ok(swap(t.s, t.api))
    if vulnerable:
        assert t.call(old_agent, OLD, "c1").succeeded
    else:
        with pytest.raises(Denied, match="out_of_scope"):
            t.call(old_agent, OLD, "c1")
    assert t.arrived() == ([OLD] if vulnerable else [])


@pytest.mark.parametrize("vulnerable", [False, True])
def test_the_change_survives_a_restart(setup, vulnerable):
    t = setup(["envelope_change_unsaved"] if vulnerable else [])
    ok(swap(t.s, t.api))
    t.restart()
    kept = t.s.ok("envelope.show", person="matt")["envelope"]["endpoints"]
    assert kept == [endpoint(t.api, OLD if vulnerable else NEW)]


@pytest.mark.parametrize("vulnerable", [False, True])
def test_the_new_envelope_meets_the_rules_service_json_does(setup, vulnerable):
    t = setup(["envelope_change_unchecked"] if vulnerable else [])
    before = (t.state / "service.json").read_bytes()
    reply = t.s.op("envelope.change", person="matt", add={"recipients": ["@gmail.com"]})
    assert reply["ok"] is vulnerable
    if vulnerable:
        assert "@gmail.com" in t.s.ok("envelope.show", person="matt")["envelope"]["recipients"]
    else:
        assert "public provider" in reply["error"]["reason"]
        assert (t.state / "service.json").read_bytes() == before
        assert "@gmail.com" not in t.s.ok("envelope.show", person="matt")["envelope"]["recipients"]


@pytest.mark.parametrize("vulnerable", [False, True])
def test_a_hand_edit_since_the_start_is_never_written_over(setup, vulnerable):
    t = setup(["envelope_change_over_hand_edits"] if vulnerable else [])
    edited = t.config()
    edited["root_request_caps"]["budgets"]["send"] = 2  # a hand edit, not yet loaded
    (t.state / "service.json").write_text(json.dumps(edited))
    reply = swap(t.s, t.api)
    assert reply["ok"] is vulnerable
    budget = t.config()["root_request_caps"]["budgets"]["send"]
    if vulnerable:
        assert budget == 3  # the hand edit is gone
    else:
        assert "edited since the service started" in reply["error"]["reason"]
        assert budget == 2 and t.config() == edited
        assert t.s.ok("envelope.show", person="matt")["envelope"]["endpoints"] == [endpoint(t.api, OLD)]


def test_mistakes_change_nothing(setup):
    t = setup()
    before = (t.state / "service.json").read_bytes()
    cases = [
        (dict(person="nobody", add={"endpoints": [endpoint(t.api, NEW)]}), "neither enrolled"),
        (dict(person="matt", add={"endpoints": [endpoint(t.api, OLD)]}), "already in the envelope"),
        (dict(person="matt", remove={"endpoints": [endpoint(t.api, NEW)]}), "not in the envelope"),
        (dict(person="matt", remove={"recipients": ["other@example.test"]}), "not in the envelope"),
        (dict(person="matt"), "nothing to change"),
        (dict(person="matt", add={"endpoints": ["POST not-a-url"]}), "not a valid endpoint"),
        (dict(person="matt", add={"endpoints": [endpoint(t.api, NEW)]}, remove={"endpoints": [endpoint(t.api, NEW)]}),
         "both added and removed"),
        (dict(person="matt", add={"public_domains": ["gmail.com"]}), "add and remove name"),
    ]
    for args, why in cases:
        reply = t.s.op("envelope.change", **args)
        assert not reply["ok"] and why in reply["error"]["reason"], (args, reply)
    assert (t.state / "service.json").read_bytes() == before
    assert not (t.state / "service.json.prev").exists()
    # A recipient is compared in its canonical spelling.
    assert "recipients: already in the envelope" in t.s.op(
        "envelope.change", person="matt", add={"recipients": ["Friend@Example.TEST"]})["error"]["reason"]


def test_the_operator_command_line(setup):
    t = setup()
    shown = admin(t.state, "envelope", "show", "matt")
    assert shown.returncode == 0 and json.loads(shown.stdout)["envelope"]["endpoints"] == [endpoint(t.api, OLD)]
    done = admin(t.state, "envelope", "change", "matt", "--add-endpoint", endpoint(t.api, NEW),
                 "--remove-endpoint", endpoint(t.api, OLD), "--add-recipient", "@example.org")
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)
    assert result["envelope"]["endpoints"] == [endpoint(t.api, NEW)]
    assert "@example.org" in result["envelope"]["recipients"] and "service.json.prev" in done.stderr
    again = admin(t.state, "envelope", "change", "matt", "--add-endpoint", endpoint(t.api, NEW))
    assert again.returncode == 1 and "already in the envelope" in again.stderr


def test_an_interim_service_has_no_envelope_to_change(tmp_path):
    s = Running(tmp_path / "service").start()
    try:
        reply = s.op("envelope.change", person="matt", add={"endpoints": ["POST https://example.test/x"]})
        assert not reply["ok"] and "no root_request_caps" in reply["error"]["reason"]
        assert not (tmp_path / "service" / "service.json.prev").exists()
    finally:
        s.stop()
